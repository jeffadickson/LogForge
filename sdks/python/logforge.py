"""Zero-dependency static-only structured logger SDK for LogForge (Python 3.10+)."""

from __future__ import annotations

import contextvars
import dataclasses
import datetime
import functools
import json
import logging
import mimetypes
import os
import queue
import secrets
import socket
import threading
import time
import traceback
import urllib.request
from typing import Any, Callable, Iterable, Optional, TypeVar

_SCOPE_VAR: contextvars.ContextVar[tuple[dict[str, Any], ...]] = contextvars.ContextVar(
    "logforge_scope_stack", default=()
)

LEVEL_ORDER = {
    "Trace": 0,
    "Debug": 1,
    "Info": 2,
    "Warn": 3,
    "Error": 4,
    "Fatal": 5,
    "Off": 99,
}

_EFFECTIVE_MIN_LEVEL: int = 99


@dataclasses.dataclass(slots=True)
class LogConfig:
    enabled: bool = True
    application: str = "python-app"
    machine: str = dataclasses.field(default_factory=socket.gethostname)
    run_id: Optional[str] = None
    minimum_level: str = "Trace"
    console_enabled: bool = False
    file_path: Optional[str] = None
    max_file_bytes: int = 10 * 1024 * 1024
    tcp_endpoint: Optional[str] = None
    udp_endpoint: Optional[str] = None
    http_endpoint: Optional[str] = None
    queue_capacity: int = 16384


def _infer_mime(kind: str, path: str) -> str:
    guessed, _ = mimetypes.guess_type(path)
    if guessed:
        return guessed
    if kind == "screenshot":
        return "image/png"
    if kind == "playwright_trace":
        return "application/zip"
    return "application/octet-stream"


def _parse_host_port(endpoint: str) -> Optional[tuple[str, int]]:
    if ":" not in endpoint:
        return None
    host, port_s = endpoint.rsplit(":", 1)
    try:
        port = int(port_s)
        if port > 0:
            return host.strip(), port
    except ValueError:
        return None
    return None


class _BackgroundDispatcher:
    def __init__(self, config: LogConfig) -> None:
        self._config = config
        self._queue: queue.Queue[Optional[str]] = queue.Queue(maxsize=max(64, config.queue_capacity))
        self._stop_event = threading.Event()
        self._tcp_sock: Optional[socket.socket] = None
        self._udp_sock: Optional[socket.socket] = (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if config.udp_endpoint else None
        )
        self._udp_target = _parse_host_port(config.udp_endpoint) if config.udp_endpoint else None
        self._thread = threading.Thread(target=self._run, name="logforge-dispatcher", daemon=True)
        self._thread.start()

    def enqueue(self, line: str) -> None:
        try:
            self._queue.put_nowait(line)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(line)
            except Exception:
                pass

    def flush(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while not self._queue.empty() and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.025)
        return self._queue.empty()

    def shutdown(self) -> None:
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout=2.0)
        self._close_tcp()
        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except Exception:
                pass
            self._udp_sock = None

    def _run(self) -> None:
        while True:
            try:
                item = self._queue.get(timeout=0.1)
            except queue.Empty:
                if self._stop_event.is_set():
                    break
                continue

            if item is None:
                self._queue.task_done()
                break

            try:
                self._dispatch_line(item)
            finally:
                self._queue.task_done()

    def _dispatch_line(self, line: str) -> None:
        if self._config.console_enabled:
            print(line, flush=True)

        if self._config.file_path:
            self._write_file(line)

        if self._config.tcp_endpoint:
            self._write_tcp(line)

        if self._udp_sock is not None and self._udp_target is not None:
            try:
                self._udp_sock.sendto((line + "\n").encode("utf-8"), self._udp_target)
            except Exception:
                pass

        if self._config.http_endpoint:
            try:
                req = urllib.request.Request(
                    self._config.http_endpoint,
                    data=(line + "\n").encode("utf-8"),
                    headers={"Content-Type": "application/x-ndjson"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0):
                    pass
            except Exception:
                pass

    def _write_file(self, line: str) -> None:
        path = self._config.file_path
        if not path:
            return
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if os.path.exists(path) and os.path.getsize(path) >= self._config.max_file_bytes:
                rotated = f"{path}.{int(time.time())}.bak"
                os.replace(path, rotated)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass

    def _write_tcp(self, line: str) -> None:
        target = _parse_host_port(self._config.tcp_endpoint or "")
        if not target:
            return
        payload = (line + "\n").encode("utf-8")
        for _ in range(2):
            try:
                if self._tcp_sock is None:
                    self._tcp_sock = socket.create_connection(target, timeout=3.0)
                self._tcp_sock.sendall(payload)
                return
            except Exception:
                self._close_tcp()

    def _close_tcp(self) -> None:
        if self._tcp_sock is not None:
            try:
                self._tcp_sock.close()
            except Exception:
                pass
            self._tcp_sock = None


class _ScopeGuard:
    def __init__(self, token: contextvars.Token[tuple[dict[str, Any], ...]]) -> None:
        self._token = token
        self._closed = False

    def __enter__(self) -> "_ScopeGuard":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            _SCOPE_VAR.reset(self._token)


class StageScope:
    def __init__(self, stage_name: str, fields: dict[str, Any]) -> None:
        self._active = _EFFECTIVE_MIN_LEVEL <= 2
        if not self._active:
            self._closed = True
            return
        self._stage_name = stage_name
        self._fields = dict(fields)
        self._start = time.perf_counter()
        self._failure: Optional[BaseException] = None
        self._artifacts: list[dict[str, Any]] = []
        self._closed = False

    def fail(self, exc: BaseException) -> None:
        if self._active:
            self._failure = exc

    def attach_artifact(
        self, kind: str, path: str, label: Optional[str] = None, mime_type: Optional[str] = None
    ) -> None:
        if not self._active:
            return
        self._artifacts.append(
            {
                "kind": kind,
                "path": path,
                "label": label,
                "mimeType": mime_type or _infer_mime(kind, path),
            }
        )

    def __enter__(self) -> "StageScope":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc is not None and self._failure is None:
            self._failure = exc
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        elapsed_ms = round((time.perf_counter() - self._start) * 1000.0, 3)
        if self._failure is not None:
            ex_text = "".join(
                traceback.format_exception(type(self._failure), self._failure, self._failure.__traceback__)
            ).strip()
            Log._emit(
                "Error",
                f"Stage '{self._stage_name}' failed after {elapsed_ms:.1f}ms: {self._failure}",
                exception=ex_text,
                stage=self._stage_name,
                elapsed_ms=elapsed_ms,
                artifacts=self._artifacts or None,
                fields=self._fields,
            )
        else:
            Log._emit(
                "Info",
                f"Stage '{self._stage_name}' completed in {elapsed_ms:.1f}ms",
                stage=self._stage_name,
                elapsed_ms=elapsed_ms,
                artifacts=self._artifacts or None,
                fields=self._fields,
            )


class Log:
    """Static-only structured logger facade matching LogForge's canonical NDJSON schema."""

    _lock = threading.Lock()
    _config = LogConfig()
    _global_props: dict[str, Any] = {}
    _sinks: list[Callable[[dict[str, Any]], None]] = []
    _dispatcher: Optional[_BackgroundDispatcher] = None

    @classmethod
    def _recompute_effective_level(cls) -> None:
        global _EFFECTIVE_MIN_LEVEL
        if not cls._config.enabled or (not cls._sinks and cls._dispatcher is None):
            _EFFECTIVE_MIN_LEVEL = 99
        else:
            _EFFECTIVE_MIN_LEVEL = LEVEL_ORDER.get(cls._config.minimum_level, 0)

    @classmethod
    def is_enabled(cls, level: str = "Info") -> bool:
        return LEVEL_ORDER.get(level, 2) >= _EFFECTIVE_MIN_LEVEL

    @classmethod
    def set_enabled(cls, enabled: bool) -> None:
        with cls._lock:
            cls._config.enabled = enabled
            if not enabled and cls._dispatcher is not None:
                cls._dispatcher.shutdown()
                cls._dispatcher = None
            elif enabled and cls._dispatcher is None:
                cfg = cls._config
                if any([cfg.console_enabled, cfg.file_path, cfg.tcp_endpoint, cfg.udp_endpoint, cfg.http_endpoint]):
                    cls._dispatcher = _BackgroundDispatcher(cfg)
            cls._recompute_effective_level()

    @classmethod
    def set_minimum_level(cls, level: str) -> None:
        with cls._lock:
            cls._config.minimum_level = level
            cls._recompute_effective_level()

    @classmethod
    def configure(
        cls,
        config: Optional[LogConfig] = None,
        *,
        enabled: bool = True,
        application: Optional[str] = None,
        machine: Optional[str] = None,
        run_id: Optional[str] = None,
        minimum_level: str = "Trace",
        console_enabled: bool = False,
        file_path: Optional[str] = None,
        tcp_endpoint: Optional[str] = None,
        udp_endpoint: Optional[str] = None,
        http_endpoint: Optional[str] = None,
    ) -> None:
        cfg = config or LogConfig(
            enabled=enabled,
            application=application or "python-app",
            machine=machine or socket.gethostname(),
            run_id=run_id,
            minimum_level=minimum_level,
            console_enabled=console_enabled,
            file_path=file_path,
            tcp_endpoint=tcp_endpoint,
            udp_endpoint=udp_endpoint,
            http_endpoint=http_endpoint,
        )
        with cls._lock:
            if cls._dispatcher is not None:
                cls._dispatcher.shutdown()
            cls._config = cfg
            needs_bg = cfg.enabled and any(
                [cfg.console_enabled, cfg.file_path, cfg.tcp_endpoint, cfg.udp_endpoint, cfg.http_endpoint]
            )
            cls._dispatcher = _BackgroundDispatcher(cfg) if needs_bg else None
            cls._recompute_effective_level()

    @classmethod
    def add_sink(cls, sink: Callable[[dict[str, Any]], None]) -> None:
        with cls._lock:
            if sink not in cls._sinks:
                cls._sinks.append(sink)
            cls._recompute_effective_level()

    @classmethod
    def clear_sinks(cls) -> None:
        with cls._lock:
            cls._sinks.clear()
            cls._recompute_effective_level()

    @classmethod
    def set_global_property(cls, key: str, value: Any) -> None:
        with cls._lock:
            if value is None:
                cls._global_props.pop(key, None)
            else:
                cls._global_props[key] = value

    @classmethod
    def set_run_id(cls, run_id: Optional[str]) -> None:
        with cls._lock:
            cls._config.run_id = run_id

    @classmethod
    def scope(cls, **fields: Any) -> _ScopeGuard:
        if _EFFECTIVE_MIN_LEVEL >= 99:
            return _ScopeGuard(_SCOPE_VAR.set(_SCOPE_VAR.get()))
        stack = _SCOPE_VAR.get()
        token = _SCOPE_VAR.set(stack + (dict(fields),))
        return _ScopeGuard(token)

    @classmethod
    def stage(cls, stage_name: str, **fields: Any) -> StageScope:
        return StageScope(stage_name, fields)

    @classmethod
    def correlation(cls, trace_id: Optional[str] = None, span_id: Optional[str] = None) -> _ScopeGuard:
        if _EFFECTIVE_MIN_LEVEL >= 99:
            return _ScopeGuard(_SCOPE_VAR.set(_SCOPE_VAR.get()))
        t_id = trace_id or secrets.token_hex(8)
        s_id = span_id or secrets.token_hex(8)
        return cls.scope(TraceId=t_id, SpanId=s_id)

    @classmethod
    def metric(cls, name: str, value: float, unit: Optional[str] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        merged_fields = dict(fields)
        merged_fields["MetricName"] = name
        merged_fields["MetricValue"] = value
        if unit:
            merged_fields["MetricUnit"] = unit
        msg = f"Metric {name}={value} {unit}" if unit else f"Metric {name}={value}"
        cls._emit("Info", msg, fields=merged_fields)

    @classmethod
    def quantity(
        cls,
        name: str,
        si_value: float,
        kind: str,
        display_unit: Optional[str] = None,
        standard_uncertainty: Optional[float] = None,
        **fields: Any,
    ) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        env: dict[str, Any] = {
            "version": 1,
            "kind": kind,
            "siValue": si_value,
        }
        if display_unit:
            env["displayUnit"] = display_unit
        if standard_uncertainty is not None:
            env["standardUncertainty"] = standard_uncertainty
        merged_fields = dict(fields)
        merged_fields[name] = env
        unit_lbl = display_unit or "SI"
        unc = f" +/- {standard_uncertainty}" if standard_uncertainty is not None else ""
        cls._emit("Info", f"Quantity {name}={si_value} {unit_lbl}{unc} ({kind})", fields=merged_fields)

    @classmethod
    def measurement(
        cls,
        name: str,
        si_value: float,
        standard_uncertainty: float,
        kind: str,
        display_unit: Optional[str] = None,
        **fields: Any,
    ) -> None:
        cls.quantity(name, si_value, kind, display_unit, standard_uncertainty, **fields)

    @classmethod
    def timed(cls, stage_name: Optional[Any] = None, **fields: Any) -> Any:
        """Decorator that wraps a synchronous function in a timed Log.stage(...) block."""
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            resolved_stage = stage_name if isinstance(stage_name, str) and stage_name else fn.__qualname__

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if _EFFECTIVE_MIN_LEVEL > 2:
                    return fn(*args, **kwargs)
                with cls.stage(resolved_stage, **fields):
                    return fn(*args, **kwargs)

            return wrapper

        if callable(stage_name):
            fn_direct = stage_name
            stage_name = None
            return decorator(fn_direct)
        return decorator

    @classmethod
    def trace(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 0:
            return
        cls._emit("Trace", message() if callable(message) else message, fields=fields)

    @classmethod
    def debug(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 1:
            return
        cls._emit("Debug", message() if callable(message) else message, fields=fields)

    @classmethod
    def info(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        cls._emit("Info", message() if callable(message) else message, fields=fields)

    @classmethod
    def warn(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 3:
            return
        cls._emit("Warn", message() if callable(message) else message, fields=fields)

    @classmethod
    def error(cls, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 4:
            return
        ex_str = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).strip() if exc else None
        cls._emit("Error", message() if callable(message) else message, exception=ex_str, fields=fields)

    @classmethod
    def fatal(cls, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 5:
            return
        ex_str = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).strip() if exc else None
        cls._emit("Fatal", message() if callable(message) else message, exception=ex_str, fields=fields)

    @classmethod
    def screenshot(cls, message: str, image_path: str, label: str = "Screenshot", **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        art = {"kind": "screenshot", "path": image_path, "label": label, "mimeType": _infer_mime("screenshot", image_path)}
        cls._emit("Info", message, artifacts=[art], fields=fields)

    @classmethod
    def playwright_trace(cls, message: str, trace_zip_path: str, label: str = "Playwright Trace", **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        art = {"kind": "playwright_trace", "path": trace_zip_path, "label": label, "mimeType": "application/zip"}
        cls._emit("Info", message, artifacts=[art], fields=fields)

    @classmethod
    def artifact(
        cls, message: str, kind: str, path: str, label: Optional[str] = None, mime_type: Optional[str] = None, **fields: Any
    ) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        art = {"kind": kind, "path": path, "label": label, "mimeType": mime_type or _infer_mime(kind, path)}
        cls._emit("Info", message, artifacts=[art], fields=fields)

    @classmethod
    def flush(cls, timeout: float = 5.0) -> bool:
        with cls._lock:
            disp = cls._dispatcher
        return disp.flush(timeout) if disp is not None else True

    @classmethod
    def shutdown(cls) -> None:
        with cls._lock:
            disp = cls._dispatcher
            cls._dispatcher = None
            cls._recompute_effective_level()
        if disp is not None:
            disp.shutdown()

    @classmethod
    def _emit(
        cls,
        level: str,
        message: str,
        *,
        exception: Optional[str] = None,
        logger: Optional[str] = None,
        stage: Optional[str] = None,
        elapsed_ms: Optional[float] = None,
        artifacts: Optional[Iterable[dict[str, Any]]] = None,
        fields: Optional[dict[str, Any]] = None,
    ) -> None:
        with cls._lock:
            cfg = cls._config
            min_ord = LEVEL_ORDER.get(cfg.minimum_level, 0)
            if not cfg.enabled or LEVEL_ORDER.get(level, 2) < min_ord:
                return
            if not cls._sinks and cls._dispatcher is None:
                return
            merged: dict[str, Any] = dict(cls._global_props)
            sinks = list(cls._sinks)
            disp = cls._dispatcher

        for frame in _SCOPE_VAR.get():
            merged.update(frame)
        if fields:
            merged.update(fields)

        run_id = merged.get("RunId") or merged.get("runId") or cfg.run_id
        resolved_stage = stage or merged.get("Stage") or merged.get("stage")

        record: dict[str, Any] = {
            "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": level,
            "logger": logger or cfg.application,
            "message": message,
            "runId": run_id,
            "machine": cfg.machine,
            "application": cfg.application,
            "processId": os.getpid(),
            "threadId": threading.get_ident(),
            "stage": resolved_stage,
            "elapsedMs": elapsed_ms,
            "exception": exception,
            "properties": merged,
            "artifacts": list(artifacts) if artifacts else [],
        }

        for sink in sinks:
            try:
                sink(record)
            except Exception:
                pass

        if disp is not None:
            disp.enqueue(json.dumps(record, default=str, separators=(",", ":")))


class LogForgeHandler(logging.Handler):
    """Bridge standard Python logging.Logger records into LogForge.Log."""

    _MAP = {
        logging.DEBUG: "Debug",
        logging.INFO: "Info",
        logging.WARNING: "Warn",
        logging.ERROR: "Error",
        logging.CRITICAL: "Fatal",
    }

    def emit(self, record: logging.LogRecord) -> None:
        level = self._MAP.get(record.levelno, "Trace" if record.levelno < logging.DEBUG else "Info")
        ex_str = None
        if record.exc_info:
            ex_str = "".join(traceback.format_exception(*record.exc_info)).strip()
        Log._emit(
            level,
            self.format(record) if self.formatter else record.getMessage(),
            exception=ex_str,
            logger=record.name,
            fields={"LineNo": record.lineno, "Module": record.module},
        )
