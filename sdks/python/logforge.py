"""Zero-dependency static-only structured logger SDK for LogForge (Python 3.10+).
Includes zero-eval disabled fast paths, SharpUnits physical quantities,
Loguru-style ergonomics (bind, catch, opt, patch, enable/disable, retention/compression, diagnose),
plus industry flagship features: spdlog backtrace ring-buffer, pino secret redaction,
glog every_n/first_n, zap sampling, and EnvFilter (LOGFORGE_FILTER).
"""

from __future__ import annotations

import asyncio
import atexit
from collections import deque
import contextvars
import dataclasses
import datetime
import functools
import gzip
import hashlib
import hmac
import inspect
import json
import logging
import math
import mimetypes
import os
import queue
import secrets
import shutil
import socket
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Callable, Iterable, Optional

_SCOPE_VAR: contextvars.ContextVar[tuple[dict[str, Any], ...]] = contextvars.ContextVar(
    "logforge_scope_stack", default=()
)

LEVEL_ORDER = {
    "Trace": 0,
    "Debug": 1,
    "Info": 2,
    "Success": 2,
    "Warn": 3,
    "Error": 4,
    "Fatal": 5,
    "Off": 99,
}

DEFAULT_REDACT_KEYS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credit_card",
    "ssn",
)

_ANSI_COLORS = {
    "Trace": "\x1b[90m",
    "Debug": "\x1b[36m",
    "Info": "\x1b[32m",
    "Success": "\x1b[92;1m",
    "Warn": "\x1b[33m",
    "Error": "\x1b[31m",
    "Fatal": "\x1b[35;1m",
}
_ANSI_RESET = "\x1b[0m"

_EFFECTIVE_MIN_LEVEL: int = 99


@dataclasses.dataclass(slots=True)
class LogConfig:
    enabled: bool = True
    application: str = "python-app"
    machine: str = dataclasses.field(default_factory=socket.gethostname)
    run_id: Optional[str] = None
    minimum_level: str = "Trace"
    console_enabled: bool = False
    console_pretty: bool = False
    console_colorize: bool = True
    file_path: Optional[str] = None
    max_file_bytes: int = 10 * 1024 * 1024
    file_retention: int = 5
    file_compression: Optional[str] = None  # None | "gz" | "zip"
    roll_interval: str = "none"  # "none" | "hourly" | "daily"
    max_age_days: int = 0
    max_total_bytes: int = 0
    spool_dir: Optional[str] = None
    max_spool_bytes: int = 16 * 1024 * 1024
    flush_on_exit: bool = True
    tcp_endpoint: Optional[str] = None
    udp_endpoint: Optional[str] = None
    http_endpoint: Optional[str] = None
    queue_capacity: int = 1_048_576
    file_buffer_bytes: int = 64 * 1024
    flush_interval_ms: int = 250
    writer_priority: str = "low"  # "low" | "lowest" | "below_normal" | "normal"
    circular_max_bytes: int = 0
    circular_segments: int = 4
    filter_spec: Optional[str] = None
    diagnose_exceptions: bool = False
    capture_caller: bool = False
    redact_enabled: bool = True
    redact_mode: str = "erase"
    redact_hmac_key: Optional[str] = None
    redact_keys: tuple[str, ...] = DEFAULT_REDACT_KEYS
    sampling_initial: int = 0
    sampling_thereafter: int = 0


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


def _parse_level_ord(raw: str, default: int = 2) -> int:
    clean = raw.strip().lower()
    mapping = {
        "trc": 0,
        "trace": 0,
        "dbg": 1,
        "debug": 1,
        "inf": 2,
        "info": 2,
        "success": 2,
        "wrn": 3,
        "warn": 3,
        "warning": 3,
        "err": 4,
        "error": 4,
        "ftl": 5,
        "fatal": 5,
        "crit": 5,
        "critical": 5,
        "off": 99,
        "none": 99,
    }
    return mapping.get(clean, default)


def _canonical_level(raw: str) -> str:
    clean = raw.strip().lower()
    mapping = {
        "trc": "Trace",
        "trace": "Trace",
        "dbg": "Debug",
        "debug": "Debug",
        "inf": "Info",
        "info": "Info",
        "success": "Info",
        "wrn": "Warn",
        "warn": "Warn",
        "warning": "Warn",
        "err": "Error",
        "error": "Error",
        "ftl": "Fatal",
        "fatal": "Fatal",
    }
    return mapping.get(clean, "Info")


def _format_exception(exc: BaseException, diagnose: bool) -> str:
    if diagnose:
        try:
            te = traceback.TracebackException.from_exception(exc, capture_locals=True)
            return "".join(te.format()).strip()
        except Exception:
            pass
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)).strip()


def _format_redacted_value(raw: Any, mode: str, hmac_key: Optional[str]) -> str:
    s = str(raw) if raw is not None else ""
    m = (mode or "erase").lower()
    if m == "mask":
        return "****" if len(s) <= 4 else f"***{s[-4:]}"
    if m in ("hmac", "hmachash", "hmac_hash"):
        key_b = (hmac_key or "logforge-default-redaction-key").encode("utf-8")
        digest = hmac.new(key_b, s.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"hmac:{digest}"
    return "[REDACTED]"


def _redact_obj(val: Any, redact_set: set[str], mode: str = "erase", hmac_key: Optional[str] = None, depth: int = 0) -> Any:
    if depth > 8:
        return val
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            if isinstance(k, str) and k.lower() in redact_set:
                out[k] = _format_redacted_value(v, mode, hmac_key)
            else:
                out[k] = _redact_obj(v, redact_set, mode, hmac_key, depth + 1)
        return out
    if isinstance(val, list):
        return [_redact_obj(x, redact_set, mode, hmac_key, depth + 1) for x in val]
    return val


def _redact_record(record: dict[str, Any], cfg: LogConfig) -> None:
    if cfg.redact_enabled and cfg.redact_keys:
        rset = {k.lower() for k in cfg.redact_keys}
        record["properties"] = _redact_obj(
            record.get("properties") or {},
            rset,
            mode=cfg.redact_mode,
            hmac_key=cfg.redact_hmac_key,
        )


def _format_pretty_line(record: dict[str, Any], colorize: bool) -> str:
    ts = str(record.get("timestampUtc", ""))[11:23]
    props = record.get("properties") or {}
    sub = props.get("LogSubLevel")
    lvl_label = "SUCCESS" if sub == "Success" else str(record.get("level", "Info")).upper()
    color_key = "Success" if sub == "Success" else str(record.get("level", "Info"))
    logger_name = str(record.get("logger", "App"))
    caller = ""
    if "CallerFile" in props:
        caller = f" ({props.get('CallerFile')}:{props.get('CallerLine', '?')})"
    msg = str(record.get("message", ""))
    if colorize:
        col = _ANSI_COLORS.get(color_key, "")
        head = f"{col}{ts} | {lvl_label:<7}{_ANSI_RESET}"
    else:
        head = f"{ts} | {lvl_label:<7}"
    return f"{head} | {logger_name}{caller} - {msg}"


def _sanitize_json_value(val: Any, depth: int = 0) -> Any:
    if depth >= 16:
        return str(val)
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {str(k): _sanitize_json_value(v, depth + 1) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(x, depth + 1) for x in val]
    return val


def _dumps_strict_ndjson(record: dict[str, Any]) -> str:
    try:
        return json.dumps(record, default=str, separators=(",", ":"), allow_nan=False)
    except ValueError:
        return json.dumps(_sanitize_json_value(record), default=str, separators=(",", ":"), allow_nan=False)


def _freeze(val: Any, parents: tuple[int, ...] = ()) -> Any:
    """Copies what the caller could still change after the call. Other objects become the text they have now."""
    if val is None or isinstance(val, (str, int, float)):
        return val
    if isinstance(val, (dict, list, tuple)):
        if id(val) in parents:
            raise ValueError("circular reference")
        parents += (id(val),)
        if isinstance(val, dict):
            return {k: _freeze(v, parents) for k, v in val.items()}
        return [_freeze(x, parents) for x in val]
    return str(val)


def _roll_bucket(interval: str) -> int:
    iv = (interval or "none").strip().lower()
    now = int(time.time())
    if iv == "hourly":
        return now // 3600
    if iv == "daily":
        return now // 86400
    return 0


def _set_thread_priority(priority: str, native_id: Optional[int] = None) -> None:
    """Best-effort OS-level priority of this or another thread (Windows only; zero deps)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        p = (priority or "low").strip().lower()
        win_prio = -2 if p in ("low", "lowest") else (0 if p == "normal" else -1)
        kernel32 = ctypes.WinDLL("kernel32")
        kernel32.OpenThread.restype = ctypes.c_void_p
        thread_set_information = 0x0020
        handle = ctypes.c_void_p(
            kernel32.OpenThread(thread_set_information, False, native_id or threading.get_native_id())
        )
        if handle:
            kernel32.SetThreadPriority(handle, win_prio)
            kernel32.CloseHandle(handle)
    except Exception:
        pass


class _ConnectPause:
    """Leaves a viewer alone for a while after a failed attempt that took long.

    Windows needs two seconds to report a refused connection, and one attempt per record would hold up the file and the shutdown.
    """

    def __init__(self) -> None:
        self._until = 0.0

    def is_over(self) -> bool:
        return time.monotonic() >= self._until

    def attempt_failed(self, started_at: float) -> None:
        now = time.monotonic()
        if now - started_at >= 0.1:
            self._until = now + 5.0


class _BackgroundDispatcher:
    _SHUTDOWN_STEP = 2.0  # Seconds without progress after which shutdown() stops waiting

    def __init__(self, config: LogConfig) -> None:
        self._config = config
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=max(64, config.queue_capacity))
        self._stop_event = threading.Event()
        self._tcp_sock: Optional[socket.socket] = None
        self._tcp_pause = _ConnectPause()
        self._http_pause = _ConnectPause()
        self._udp_sock: Optional[socket.socket] = (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if config.udp_endpoint else None
        )
        self._udp_target = _parse_host_port(config.udp_endpoint) if config.udp_endpoint else None
        self._rotate_seq = 0
        self._last_bucket = _roll_bucket(config.roll_interval)
        self._spool_lock = threading.Lock()
        self._dropped_count = 0
        self._dropped_lock = threading.Lock()
        self._waiting = 0
        self._priority_lock = threading.Lock()
        self._file_fh: Any = None
        self._file_bytes = 0
        self._file_dirty = False
        self._last_flush = time.monotonic()
        self._flush_interval = max(0.01, (config.flush_interval_ms or 250) / 1000.0)
        self._thread = threading.Thread(target=self._run_and_close, name="logforge-dispatcher", daemon=True)
        self._thread.start()

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    def _inc_dropped(self) -> None:
        with self._dropped_lock:
            self._dropped_count += 1

    def _change_waiting(self, delta: int) -> None:
        # While a call waits for the writer, a busy system must not starve it.
        with self._priority_lock:
            self._waiting += delta
            if self._thread.native_id is not None:
                _set_thread_priority("normal" if self._waiting else self._config.writer_priority, self._thread.native_id)

    def enqueue(self, record: dict[str, Any], redact: bool) -> None:
        """Hands a record to the writer thread. Nothing in it may change afterwards."""
        item = (record, redact)
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            try:
                old = self._queue.get_nowait()
                if isinstance(old, tuple):
                    self._inc_dropped()
                self._queue.put_nowait(item)
            except Exception:
                self._inc_dropped()

    def flush(self, timeout: float = 5.0) -> bool:
        self._change_waiting(1)
        try:
            return self._flush(timeout)
        finally:
            self._change_waiting(-1)

    def _flush(self, timeout: float) -> bool:
        done = threading.Event()
        sentinel = ("__FLUSH__", done)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self._queue.put_nowait(sentinel)
                break
            except queue.Full:
                time.sleep(0.005)
        else:
            return False
        remaining = max(0.01, deadline - time.monotonic())
        return done.wait(timeout=remaining)

    def shutdown(self) -> None:
        self._change_waiting(1)
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        # The buffer can hold more than two seconds of work: go on while it shrinks, up to 30 seconds.
        give_up_at = time.monotonic() + 30.0
        left = self._queue.qsize() + 1
        self._thread.join(timeout=self._SHUTDOWN_STEP)
        while self._thread.is_alive() and self._queue.qsize() < left and time.monotonic() < give_up_at:
            left = self._queue.qsize()
            self._thread.join(timeout=self._SHUTDOWN_STEP)
        # A writer that is still busy keeps its file and sockets. It closes them itself when it is done.

    def _flush_file(self) -> None:
        if self._file_fh is not None and self._file_dirty:
            try:
                self._file_fh.flush()
            except Exception:
                pass
            self._file_dirty = False
            self._last_flush = time.monotonic()

    def _close_file(self) -> None:
        if self._file_fh is not None:
            try:
                if self._file_dirty:
                    self._file_fh.flush()
                self._file_fh.close()
            except Exception:
                pass
            self._file_fh = None
            self._file_dirty = False

    def _handle_item(self, item: Any) -> bool:
        if item is None:
            self._flush_file()
            return False
        if isinstance(item, tuple) and len(item) == 2 and item[0] == "__FLUSH__":
            self._flush_file()
            item[1].set()
            return True
        try:
            line, pretty = self._to_text(item[0], item[1])
        except Exception:
            # A value that can't be written costs its own record, not the writer thread.
            self._inc_dropped()
            return True
        self._dispatch_item(line, pretty)
        return True

    def _to_text(self, record: dict[str, Any], redact: bool) -> tuple[str, str]:
        if redact:
            _redact_record(record, self._config)
        pretty = _format_pretty_line(record, self._config.console_colorize) if self._config.console_pretty else ""
        return _dumps_strict_ndjson(record), pretty

    def _run_and_close(self) -> None:
        try:
            self._run()
        finally:
            self._close_file()
            self._close_tcp()
            if self._udp_sock is not None:
                self._udp_sock.close()
                self._udp_sock = None

    def _run(self) -> None:
        with self._priority_lock:
            if not self._waiting:
                _set_thread_priority(self._config.writer_priority)
        while True:
            try:
                item = self._queue.get(timeout=self._flush_interval)
            except queue.Empty:
                self._flush_file()
                if self._stop_event.is_set():
                    break
                continue

            try:
                keep_going = self._handle_item(item)
            finally:
                self._queue.task_done()
            if not keep_going:
                break

            # Batch-drain queued records to minimize disk/network flush syscalls.
            drained = 0
            while drained < 1024:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    keep_going = self._handle_item(nxt)
                finally:
                    self._queue.task_done()
                if not keep_going:
                    return
                drained += 1
                if time.monotonic() - self._last_flush >= self._flush_interval:
                    self._flush_file()
            if time.monotonic() - self._last_flush >= self._flush_interval:
                self._flush_file()
        self._flush_file()
        # Boost priority temporarily on exit so final drain & close are never starved.
        _set_thread_priority("normal")
        while True:
            try:
                rem = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                if rem is not None:
                    self._handle_item(rem)
            finally:
                self._queue.task_done()

    def _dispatch_item(self, line: str, pretty: str) -> None:
        if self._config.console_enabled:
            print(pretty or line, flush=True)

        if self._config.file_path:
            self._write_file(line)

        if self._config.tcp_endpoint:
            self._write_tcp(line)

        if self._udp_sock is not None and self._udp_target is not None:
            try:
                self._udp_sock.sendto((line + "\n").encode("utf-8"), self._udp_target)
            except Exception:
                pass

        if self._config.http_endpoint and not self._http_pause.is_over():
            self._enqueue_spool("http", line)
        elif self._config.http_endpoint:
            sent = False
            started_at = time.monotonic()
            try:
                req = urllib.request.Request(
                    self._config.http_endpoint,
                    data=(line + "\n").encode("utf-8"),
                    headers={"Content-Type": "application/x-ndjson"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    sent = 200 <= getattr(resp, "status", 200) < 300
            except urllib.error.HTTPError:
                pass
            except Exception:
                self._http_pause.attempt_failed(started_at)
            if sent:
                self._drain_spool_http()
            else:
                self._enqueue_spool("http", line)

    def _effective_file_limits(self) -> tuple[int, int, int]:
        if self._config.circular_max_bytes > 0:
            segs = max(2, int(self._config.circular_segments or 4))
            slot = max(256, int(self._config.circular_max_bytes) // segs)
            return slot, segs - 1, int(self._config.circular_max_bytes)
        return max(256, int(self._config.max_file_bytes)), int(self._config.file_retention), int(self._config.max_total_bytes)

    def _write_file(self, line: str) -> None:
        path = self._config.file_path
        if not path:
            return
        try:
            eff_max_file, eff_retention, eff_max_total = self._effective_file_limits()
            if self._file_fh is None:
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                buf_size = max(4096, min(4 * 1024 * 1024, int(self._config.file_buffer_bytes or 65536)))
                self._file_bytes = os.path.getsize(path) if os.path.exists(path) else 0
                self._file_fh = open(path, "a", encoding="utf-8", buffering=buf_size)
            bucket = _roll_bucket(self._config.roll_interval)
            time_roll = (self._config.roll_interval or "none").lower() != "none" and bucket != self._last_bucket and self._file_bytes > 0
            size_roll = self._file_bytes >= eff_max_file and self._file_bytes > 0
            if time_roll or size_roll:
                self._close_file()
                self._last_bucket = bucket
                self._rotate_seq += 1
                stamp = f"{int(time.time())}.{self._rotate_seq:04d}"
                rotated = f"{path}.{stamp}.bak"
                os.replace(path, rotated)
                comp = (self._config.file_compression or "").strip().lower()
                if comp == "gz":
                    gz_path = rotated + ".gz"
                    with open(rotated, "rb") as src, gzip.open(gz_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    os.remove(rotated)
                elif comp == "zip":
                    zip_path = rotated + ".zip"
                    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        zf.write(rotated, arcname=os.path.basename(rotated))
                    os.remove(rotated)
                self._file_bytes = 0
                self._prune_rotated(path, eff_retention, eff_max_total, 0)
                buf_size = max(4096, min(4 * 1024 * 1024, int(self._config.file_buffer_bytes or 65536)))
                self._file_fh = open(path, "a", encoding="utf-8", buffering=buf_size)
            payload = line + "\n"
            self._file_fh.write(payload)
            self._file_bytes += len(payload.encode("utf-8"))
            self._file_dirty = True
        except Exception:
            pass

    def _prune_rotated(self, base_path: str, retention: int, max_total_bytes: int, active_bytes: int) -> None:
        parent = os.path.dirname(base_path) or "."
        base_name = os.path.basename(base_path) + "."
        try:
            rotated = [
                os.path.join(parent, f)
                for f in os.listdir(parent)
                if f.startswith(base_name) and ".bak" in f
            ]
            rotated.sort()
            if self._config.max_age_days > 0:
                cutoff = time.time() - (self._config.max_age_days * 86400.0)
                kept = []
                for p in rotated:
                    try:
                        if os.path.getmtime(p) < cutoff:
                            os.remove(p)
                        else:
                            kept.append(p)
                    except Exception:
                        kept.append(p)
                rotated = kept
            if retention > 0:
                while len(rotated) > retention:
                    oldest = rotated.pop(0)
                    try:
                        os.remove(oldest)
                    except Exception:
                        pass
            if max_total_bytes > 0:
                total = active_bytes
                for p in rotated:
                    try:
                        total += os.path.getsize(p)
                    except Exception:
                        pass
                while rotated and total > max_total_bytes:
                    oldest = rotated.pop(0)
                    try:
                        sz = os.path.getsize(oldest)
                        os.remove(oldest)
                        total -= sz
                    except Exception:
                        break
        except Exception:
            pass

    def _enqueue_spool(self, kind: str, line: str) -> None:
        sdir = self._config.spool_dir
        if not sdir:
            return
        try:
            with self._spool_lock:
                os.makedirs(sdir, exist_ok=True)
                sp = os.path.join(sdir, f"logforge-spool-{kind}.ndjson")
                payload = (line + "\n").encode("utf-8")
                max_b = self._config.max_spool_bytes if self._config.max_spool_bytes > 0 else 16 * 1024 * 1024
                cur_b = os.path.getsize(sp) if os.path.exists(sp) else 0
                if cur_b + len(payload) > max_b:
                    return
                with open(sp, "ab") as fh:
                    fh.write(payload)
        except Exception:
            pass

    def _drain_spool_tcp(self) -> None:
        sdir = self._config.spool_dir
        if not sdir or self._tcp_sock is None:
            return
        sp = os.path.join(sdir, "logforge-spool-tcp.ndjson")
        with self._spool_lock:
            if not os.path.exists(sp):
                return
            try:
                with open(sp, "r", encoding="utf-8") as fh:
                    lines = [ln for ln in fh.read().splitlines() if ln.strip()]
                os.remove(sp)
            except Exception:
                return
        sent = 0
        try:
            for ln in lines:
                self._tcp_sock.sendall((ln + "\n").encode("utf-8"))
                sent += 1
        except Exception:
            for ln in lines[sent:]:
                self._enqueue_spool("tcp", ln)

    def _drain_spool_http(self) -> None:
        sdir = self._config.spool_dir
        ep = self._config.http_endpoint
        if not sdir or not ep:
            return
        sp = os.path.join(sdir, "logforge-spool-http.ndjson")
        with self._spool_lock:
            if not os.path.exists(sp):
                return
            try:
                with open(sp, "r", encoding="utf-8") as fh:
                    lines = [ln for ln in fh.read().splitlines() if ln.strip()]
                os.remove(sp)
            except Exception:
                return
        sent = 0
        try:
            for ln in lines:
                req = urllib.request.Request(
                    ep,
                    data=(ln + "\n").encode("utf-8"),
                    headers={"Content-Type": "application/x-ndjson"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    if not (200 <= getattr(resp, "status", 200) < 300):
                        raise RuntimeError("http spool drain failed")
                sent += 1
        except Exception:
            for ln in lines[sent:]:
                self._enqueue_spool("http", ln)

    def _write_tcp(self, line: str) -> None:
        target = _parse_host_port(self._config.tcp_endpoint or "")
        if not target:
            return
        payload = (line + "\n").encode("utf-8")
        for _ in range(2):
            try:
                if self._tcp_sock is None:
                    if not self._tcp_pause.is_over():
                        break
                    started_at = time.monotonic()
                    try:
                        self._tcp_sock = socket.create_connection(target, timeout=3.0)
                    except Exception:
                        self._tcp_pause.attempt_failed(started_at)
                        raise
                self._tcp_sock.sendall(payload)
                self._drain_spool_tcp()
                return
            except Exception:
                self._close_tcp()
        self._enqueue_spool("tcp", line)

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
            ex_text = _format_exception(self._failure, Log._config.diagnose_exceptions)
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


class _CatchContext:
    def __init__(
        self,
        exception: Any = Exception,
        *,
        level: str = "Error",
        reraise: bool = False,
        default: Any = None,
        message: Optional[str] = None,
        diagnose: Optional[bool] = None,
        bound_fields: Optional[dict[str, Any]] = None,
    ) -> None:
        self._exception = exception
        self._level = level
        self._reraise = reraise
        self._default = default
        self._message = message
        self._diagnose = diagnose
        self._bound_fields = bound_fields or {}

    def __enter__(self) -> "_CatchContext":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if exc is None or not isinstance(exc, self._exception):
            return False
        self._log_caught(exc, "with-block")
        return not self._reraise

    def _log_caught(self, exc: BaseException, origin: str) -> None:
        if _EFFECTIVE_MIN_LEVEL > _parse_level_ord(self._level, 4):
            return
        diag = Log._config.diagnose_exceptions if self._diagnose is None else self._diagnose
        ex_text = _format_exception(exc, diag)
        msg = self._message or f"An error occurred in '{origin}': {exc}"
        Log._emit(
            _canonical_level(self._level),
            msg,
            exception=ex_text,
            fields=dict(self._bound_fields) if self._bound_fields else None,
        )

    def __call__(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    return await fn(*args, **kwargs)
                except self._exception as exc:  # type: ignore[misc]
                    self._log_caught(exc, fn.__qualname__)
                    if self._reraise:
                        raise
                    return self._default

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return fn(*args, **kwargs)
            except self._exception as exc:  # type: ignore[misc]
                self._log_caught(exc, fn.__qualname__)
                if self._reraise:
                    raise
                return self._default

        return wrapper


class _OptLogger:
    def __init__(
        self,
        *,
        depth: int = 0,
        exception: Optional[BaseException] = None,
        lazy: bool = False,
        diagnose: Optional[bool] = None,
        record_caller: bool = True,
        logger_name: Optional[str] = None,
        bound_fields: Optional[dict[str, Any]] = None,
    ) -> None:
        self._depth = depth
        self._exception = exception
        self._lazy = lazy
        self._diagnose = diagnose
        self._record_caller = record_caller
        self._logger_name = logger_name
        self._bound_fields = bound_fields or {}

    def _dispatch(self, level: str, message: Any, exc: Optional[BaseException], fields: dict[str, Any], is_success: bool = False) -> None:
        ord_v = LEVEL_ORDER.get(level, 2)
        if ord_v < _EFFECTIVE_MIN_LEVEL:
            return
        msg_str = str(message() if (self._lazy or callable(message)) else message)
        merged = dict(self._bound_fields)
        merged.update(fields)
        if is_success:
            merged["LogSubLevel"] = "Success"
        if self._record_caller:
            try:
                frame = sys._getframe(self._depth + 2)
                merged["CallerFile"] = os.path.basename(frame.f_code.co_filename)
                merged["CallerFunc"] = frame.f_code.co_name
                merged["CallerLine"] = frame.f_lineno
            except Exception:
                pass
        chosen_exc = exc if exc is not None else self._exception
        ex_str = None
        if chosen_exc is not None:
            diag = Log._config.diagnose_exceptions if self._diagnose is None else self._diagnose
            ex_str = _format_exception(chosen_exc, diag)
        Log._emit(level, msg_str, exception=ex_str, logger=self._logger_name, fields=merged)

    def trace(self, message: Any, **fields: Any) -> None:
        self._dispatch("Trace", message, None, fields)

    def debug(self, message: Any, **fields: Any) -> None:
        self._dispatch("Debug", message, None, fields)

    def info(self, message: Any, **fields: Any) -> None:
        self._dispatch("Info", message, None, fields)

    def success(self, message: Any, **fields: Any) -> None:
        self._dispatch("Info", message, None, fields, is_success=True)

    def warn(self, message: Any, **fields: Any) -> None:
        self._dispatch("Warn", message, None, fields)

    def error(self, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        self._dispatch("Error", message, exc, fields)

    def fatal(self, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        self._dispatch("Fatal", message, exc, fields)


class BoundLogger:
    """Lightweight pre-bound structured child logger (`Log.bind(...)`)."""

    def __init__(self, fields: dict[str, Any]) -> None:
        self._fields = dict(fields)

    def bind(self, **extra: Any) -> "BoundLogger":
        merged = dict(self._fields)
        merged.update(extra)
        return BoundLogger(merged)

    def opt(self, **kwargs: Any) -> _OptLogger:
        return _OptLogger(bound_fields=self._fields, **kwargs)

    def catch(self, exception: Any = Exception, **kwargs: Any) -> Any:
        return _CatchContext(exception, bound_fields=self._fields, **kwargs)

    def stage(self, stage_name: str, **fields: Any) -> StageScope:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return StageScope(stage_name, fields)
        merged = dict(self._fields)
        merged.update(fields)
        return StageScope(stage_name, merged)

    def _merge(self, fields: dict[str, Any]) -> dict[str, Any]:
        if not fields:
            return dict(self._fields)
        merged = dict(self._fields)
        merged.update(fields)
        return merged

    def trace(self, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 0:
            return
        Log._emit("Trace", message() if callable(message) else message, fields=self._merge(fields))

    def debug(self, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 1:
            return
        Log._emit("Debug", message() if callable(message) else message, fields=self._merge(fields))

    def info(self, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        Log._emit("Info", message() if callable(message) else message, fields=self._merge(fields))

    def success(self, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        m = self._merge(fields)
        m["LogSubLevel"] = "Success"
        Log._emit("Info", message() if callable(message) else message, fields=m)

    def warn(self, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 3:
            return
        Log._emit("Warn", message() if callable(message) else message, fields=self._merge(fields))

    def error(self, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 4:
            return
        ex_str = _format_exception(exc, Log._config.diagnose_exceptions) if exc else None
        Log._emit("Error", message() if callable(message) else message, exception=ex_str, fields=self._merge(fields))

    def fatal(self, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 5:
            return
        ex_str = _format_exception(exc, Log._config.diagnose_exceptions) if exc else None
        Log._emit("Fatal", message() if callable(message) else message, exception=ex_str, fields=self._merge(fields))

    def metric(self, name: str, value: float, unit: Optional[str] = None, **fields: Any) -> None:
        Log.metric(name, value, unit=unit, **self._merge(fields))

    def quantity(
        self,
        name: str,
        si_value: float,
        kind: str,
        display_unit: Optional[str] = None,
        standard_uncertainty: Optional[float] = None,
        **fields: Any,
    ) -> None:
        Log.quantity(name, si_value, kind, display_unit=display_unit, standard_uncertainty=standard_uncertainty, **self._merge(fields))

    def measurement(
        self,
        name: str,
        si_value: float,
        standard_uncertainty: float,
        kind: str,
        display_unit: Optional[str] = None,
        **fields: Any,
    ) -> None:
        Log.measurement(name, si_value, standard_uncertainty, kind, display_unit=display_unit, **self._merge(fields))


@dataclasses.dataclass
class _SinkEntry:
    sink_id: int
    callback: Callable[[dict[str, Any]], None]
    min_level: int = 0
    filter_fn: Optional[Callable[[dict[str, Any]], bool]] = None


class Log:
    """Static-only structured logger facade matching LogForge's canonical NDJSON schema."""

    _lock = threading.Lock()
    _config = LogConfig()
    _global_props: dict[str, Any] = {}
    _sinks: list[_SinkEntry] = []
    _next_sink_id: int = 1
    _patchers: list[Callable[[dict[str, Any]], None]] = []
    _disabled_prefixes: set[str] = set()
    _env_default_level: Optional[int] = None
    _env_rules: dict[str, int] = {}
    _dispatcher: Optional[_BackgroundDispatcher] = None
    _bt_capacity: int = 0
    _bt_max_level: int = 1
    _bt_auto_dump: bool = True
    _bt_buffer: deque[dict[str, Any]] = deque()
    _every_counters: dict[str, int] = {}
    _sample_buckets: dict[tuple[str, str], tuple[int, int]] = {}

    @classmethod
    def _recompute_effective_level(cls) -> None:
        global _EFFECTIVE_MIN_LEVEL
        if not cls._config.enabled or (not cls._sinks and cls._dispatcher is None and cls._bt_capacity <= 0):
            _EFFECTIVE_MIN_LEVEL = 99
        else:
            cfg_ord = LEVEL_ORDER.get(cls._config.minimum_level, 0)
            if cls._bt_capacity > 0:
                _EFFECTIVE_MIN_LEVEL = 0
            else:
                candidates = [cfg_ord]
                if cls._env_default_level is not None:
                    candidates.append(cls._env_default_level)
                if cls._env_rules:
                    candidates.extend(cls._env_rules.values())
                _EFFECTIVE_MIN_LEVEL = min(candidates)

    @classmethod
    def _parse_filter_spec_locked(cls, spec: Optional[str]) -> None:
        cls._env_default_level = None
        cls._env_rules.clear()
        raw = spec if spec is not None else os.environ.get("LOGFORGE_FILTER", "")
        if not raw or not raw.strip():
            return
        for part in raw.split(","):
            tok = part.strip()
            if not tok:
                continue
            if "=" in tok:
                mod, lvl = tok.split("=", 1)
                cls._env_rules[mod.strip().lower()] = _parse_level_ord(lvl, 2)
            else:
                cls._env_default_level = _parse_level_ord(tok, 2)

    @classmethod
    def _resolve_logger_min_level_locked(cls, logger_name: str) -> int:
        name_l = logger_name.lower()
        for pref in cls._disabled_prefixes:
            if not pref or name_l == pref or name_l.startswith(pref + "."):
                return 99

        best_len = -1
        best_ord: Optional[int] = None
        for mod, lvl in cls._env_rules.items():
            matched = (
                name_l.startswith(mod[:-1])
                if mod.endswith("*")
                else (name_l == mod or name_l.startswith(mod + "."))
            )
            if matched and len(mod) > best_len:
                best_len = len(mod)
                best_ord = lvl
        if best_ord is not None:
            return best_ord
        if cls._env_default_level is not None:
            return cls._env_default_level
        return LEVEL_ORDER.get(cls._config.minimum_level, 0)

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
    def set_filter_spec(cls, spec: Optional[str]) -> None:
        with cls._lock:
            cls._config.filter_spec = spec
            cls._parse_filter_spec_locked(spec)
            cls._recompute_effective_level()

    @classmethod
    def disable(cls, module_prefix: str) -> None:
        with cls._lock:
            cls._disabled_prefixes.add(module_prefix.strip().lower())

    @classmethod
    def enable(cls, module_prefix: str) -> None:
        with cls._lock:
            p = module_prefix.strip().lower()
            cls._disabled_prefixes.discard(p)
            cls._env_rules.pop(p, None)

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
        console_pretty: bool = False,
        console_colorize: bool = True,
        file_path: Optional[str] = None,
        max_file_bytes: int = 10 * 1024 * 1024,
        file_retention: int = 5,
        file_compression: Optional[str] = None,
        roll_interval: str = "none",
        max_age_days: int = 0,
        max_total_bytes: int = 0,
        circular_max_bytes: int = 0,
        circular_segments: int = 4,
        spool_dir: Optional[str] = None,
        max_spool_bytes: int = 16 * 1024 * 1024,
        flush_on_exit: bool = True,
        queue_capacity: int = 1_048_576,
        file_buffer_bytes: int = 64 * 1024,
        flush_interval_ms: int = 250,
        writer_priority: str = "low",
        tcp_endpoint: Optional[str] = None,
        udp_endpoint: Optional[str] = None,
        http_endpoint: Optional[str] = None,
        filter_spec: Optional[str] = None,
        diagnose_exceptions: bool = False,
        capture_caller: bool = False,
        redact_enabled: bool = True,
        redact_mode: str = "erase",
        redact_hmac_key: Optional[str] = None,
        redact_keys: tuple[str, ...] = DEFAULT_REDACT_KEYS,
        sampling_initial: int = 0,
        sampling_thereafter: int = 0,
    ) -> None:
        cfg = config or LogConfig(
            enabled=enabled,
            application=application or "python-app",
            machine=machine or socket.gethostname(),
            run_id=run_id,
            minimum_level=minimum_level,
            console_enabled=console_enabled,
            console_pretty=console_pretty,
            console_colorize=console_colorize,
            file_path=file_path,
            max_file_bytes=max_file_bytes,
            file_retention=file_retention,
            file_compression=file_compression,
            roll_interval=roll_interval,
            max_age_days=max_age_days,
            max_total_bytes=max_total_bytes,
            circular_max_bytes=circular_max_bytes,
            circular_segments=circular_segments,
            spool_dir=spool_dir,
            max_spool_bytes=max_spool_bytes,
            flush_on_exit=flush_on_exit,
            queue_capacity=queue_capacity,
            file_buffer_bytes=file_buffer_bytes,
            flush_interval_ms=flush_interval_ms,
            writer_priority=writer_priority,
            tcp_endpoint=tcp_endpoint,
            udp_endpoint=udp_endpoint,
            http_endpoint=http_endpoint,
            filter_spec=filter_spec,
            diagnose_exceptions=diagnose_exceptions,
            capture_caller=capture_caller,
            redact_enabled=redact_enabled,
            redact_mode=redact_mode,
            redact_hmac_key=redact_hmac_key,
            redact_keys=redact_keys,
            sampling_initial=sampling_initial,
            sampling_thereafter=sampling_thereafter,
        )
        with cls._lock:
            if cls._dispatcher is not None:
                cls._dispatcher.shutdown()
            cls._config = cfg
            cls._parse_filter_spec_locked(cfg.filter_spec)
            needs_bg = cfg.enabled and any(
                [cfg.console_enabled, cfg.file_path, cfg.tcp_endpoint, cfg.udp_endpoint, cfg.http_endpoint]
            )
            cls._dispatcher = _BackgroundDispatcher(cfg) if needs_bg else None
            if cfg.enabled and cfg.flush_on_exit and not getattr(cls, "_exit_hook_installed", False):
                cls._exit_hook_installed = True
                atexit.register(cls.shutdown)
            cls._recompute_effective_level()

    @classmethod
    def add_sink(
        cls,
        sink: Callable[[dict[str, Any]], None],
        *,
        min_level: str = "Trace",
        filter_fn: Optional[Callable[[dict[str, Any]], bool]] = None,
    ) -> int:
        with cls._lock:
            sid = cls._next_sink_id
            cls._next_sink_id += 1
            cls._sinks.append(_SinkEntry(sid, sink, _parse_level_ord(min_level, 0), filter_fn))
            cls._recompute_effective_level()
            return sid

    @classmethod
    def remove_sink(cls, sink: Callable[[dict[str, Any]], None]) -> None:
        with cls._lock:
            cls._sinks = [s for s in cls._sinks if s.callback != sink]
            cls._recompute_effective_level()

    @classmethod
    def remove_sink_by_id(cls, sink_id: int) -> bool:
        with cls._lock:
            before = len(cls._sinks)
            cls._sinks = [s for s in cls._sinks if s.sink_id != sink_id]
            cls._recompute_effective_level()
            return len(cls._sinks) < before

    @classmethod
    def clear_sinks(cls) -> None:
        with cls._lock:
            cls._sinks.clear()
            cls._patchers.clear()
            cls._disabled_prefixes.clear()
            cls._every_counters.clear()
            cls._sample_buckets.clear()
            cls._bt_capacity = 0
            cls._bt_buffer.clear()
            cls._recompute_effective_level()

    @classmethod
    def add_patcher(cls, fn: Callable[[dict[str, Any]], None]) -> None:
        with cls._lock:
            cls._patchers.append(fn)

    @classmethod
    def clear_patchers(cls) -> None:
        with cls._lock:
            cls._patchers.clear()

    @classmethod
    def enable_backtrace(
        cls, capacity: int = 64, max_level: str = "Debug", auto_dump_on_error: bool = True
    ) -> None:
        with cls._lock:
            cls._bt_capacity = max(1, capacity)
            cls._bt_max_level = _parse_level_ord(max_level, 1)
            cls._bt_auto_dump = auto_dump_on_error
            cls._bt_buffer = deque(maxlen=cls._bt_capacity)
            cls._recompute_effective_level()

    @classmethod
    def disable_backtrace(cls) -> None:
        with cls._lock:
            cls._bt_capacity = 0
            cls._bt_buffer.clear()
            cls._recompute_effective_level()

    @classmethod
    def dump_backtrace(cls) -> int:
        with cls._lock:
            buffered = list(cls._bt_buffer)
            cls._bt_buffer.clear()
            sinks = list(cls._sinks)
            disp = cls._dispatcher
        if not buffered:
            return 0
        for rec in buffered:
            rec.setdefault("properties", {})["Backtrace"] = True
            cls._deliver(rec, sinks, disp)
        return len(buffered)

    @classmethod
    def bind(cls, **fields: Any) -> BoundLogger:
        return BoundLogger(fields)

    @classmethod
    def opt(
        cls,
        *,
        depth: int = 0,
        exception: Optional[BaseException] = None,
        lazy: bool = False,
        diagnose: Optional[bool] = None,
        record_caller: bool = True,
        logger: Optional[str] = None,
    ) -> _OptLogger:
        return _OptLogger(
            depth=depth,
            exception=exception,
            lazy=lazy,
            diagnose=diagnose,
            record_caller=record_caller,
            logger_name=logger,
        )

    @classmethod
    def catch(
        cls,
        exception: Any = Exception,
        *,
        level: str = "Error",
        reraise: bool = False,
        default: Any = None,
        message: Optional[str] = None,
        diagnose: Optional[bool] = None,
    ) -> Any:
        # Handle bare @Log.catch without parens
        if inspect.isfunction(exception) or inspect.iscoroutinefunction(exception):
            fn = exception
            return _CatchContext(Exception, level=level, reraise=reraise, default=default, message=message, diagnose=diagnose)(fn)
        return _CatchContext(exception, level=level, reraise=reraise, default=default, message=message, diagnose=diagnose)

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
    def every_n(cls, key: str, n: int, level: str, message: Any, **fields: Any) -> None:
        if n <= 0 or _parse_level_ord(level, 2) < _EFFECTIVE_MIN_LEVEL:
            return
        with cls._lock:
            count = cls._every_counters.get(key, 0) + 1
            cls._every_counters[key] = count
        if (count - 1) % n == 0:
            cls._emit(_canonical_level(level), message() if callable(message) else message, fields=fields)

    @classmethod
    def first_n(cls, key: str, n: int, level: str, message: Any, **fields: Any) -> None:
        if n <= 0 or _parse_level_ord(level, 2) < _EFFECTIVE_MIN_LEVEL:
            return
        with cls._lock:
            count = cls._every_counters.get(key, 0) + 1
            cls._every_counters[key] = count
        if count <= n:
            cls._emit(_canonical_level(level), message() if callable(message) else message, fields=fields)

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
    def log_template(cls, level: str, template: str, **fields: Any) -> None:
        lvl_ord = _parse_level_ord(level, 2)
        if _EFFECTIVE_MIN_LEVEL > lvl_ord:
            return
        rendered = template
        for k, v in fields.items():
            rendered = rendered.replace(f"{{{k}}}", str(v))
        extra = dict(fields)
        extra["MessageTemplate"] = template
        cls._emit(level, rendered, fields=extra)

    @classmethod
    def success(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 2:
            return
        merged = dict(fields)
        merged["LogSubLevel"] = "Success"
        cls._emit("Info", message() if callable(message) else message, fields=merged)

    @classmethod
    def warn(cls, message: Any, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 3:
            return
        cls._emit("Warn", message() if callable(message) else message, fields=fields)

    @classmethod
    def error(cls, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 4:
            return
        ex_str = _format_exception(exc, cls._config.diagnose_exceptions) if exc else None
        cls._emit("Error", message() if callable(message) else message, exception=ex_str, fields=fields)

    @classmethod
    def fatal(cls, message: Any, exc: Optional[BaseException] = None, **fields: Any) -> None:
        if _EFFECTIVE_MIN_LEVEL > 5:
            return
        ex_str = _format_exception(exc, cls._config.diagnose_exceptions) if exc else None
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
    def dropped_count(cls) -> int:
        disp = cls._dispatcher
        return disp.dropped_count if disp is not None else 0

    @classmethod
    def flush(cls, timeout: float = 5.0) -> bool:
        with cls._lock:
            disp = cls._dispatcher
        return disp.flush(timeout) if disp is not None else True

    @classmethod
    async def complete(cls, timeout: float = 5.0) -> bool:
        """Async equivalent of Log.flush() (`Loguru logger.complete()`)."""
        return await asyncio.to_thread(cls.flush, timeout)

    _remote_stop_event: Optional[threading.Event] = None
    _remote_thread: Optional[threading.Thread] = None

    @classmethod
    def enable_remote_level_control(
        cls,
        control_url: str,
        interval_sec: float = 5.0,
        application: Optional[str] = None,
    ) -> None:
        cls.disable_remote_level_control()
        stop_ev = threading.Event()
        app_name = application or cls._config.application
        sep = "&" if "?" in control_url else "?"
        target = f"{control_url}{sep}app={urllib.parse.quote(app_name)}" if app_name else control_url

        def _poll() -> None:
            last_ver = -1
            while not stop_ev.is_set():
                try:
                    req = urllib.request.Request(target, method="GET")
                    with urllib.request.urlopen(req, timeout=3.0) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    ver = int(data.get("version", 0))
                    if ver != last_ver:
                        last_ver = ver
                        spec = data.get("effectiveFilterSpec")
                        with cls._lock:
                            cls._config.filter_spec = spec
                            cls._parse_filter_spec_locked(spec)
                            cls._recompute_effective_level()
                except Exception:
                    pass
                stop_ev.wait(max(0.1, float(interval_sec)))

        t = threading.Thread(target=_poll, name="logforge-py-remote-ctrl", daemon=True)
        with cls._lock:
            cls._remote_stop_event = stop_ev
            cls._remote_thread = t
        t.start()

    @classmethod
    def disable_remote_level_control(cls) -> None:
        with cls._lock:
            ev = cls._remote_stop_event
            th = cls._remote_thread
            cls._remote_stop_event = None
            cls._remote_thread = None
        if ev is not None:
            ev.set()
        if th is not None and th.is_alive():
            th.join(timeout=1.0)

    @classmethod
    def shutdown(cls) -> None:
        cls.disable_remote_level_control()
        with cls._lock:
            disp = cls._dispatcher
            cls._dispatcher = None
            cls._recompute_effective_level()
        if disp is not None:
            disp.shutdown()

    @classmethod
    def _deliver(
        cls,
        record: dict[str, Any],
        sinks: list[_SinkEntry],
        disp: Optional[_BackgroundDispatcher],
        redact: bool = False,
    ) -> None:
        lvl_ord = LEVEL_ORDER.get(str(record.get("level", "Info")), 2)
        for entry in sinks:
            if lvl_ord < entry.min_level:
                continue
            if entry.filter_fn is not None:
                try:
                    if not entry.filter_fn(record):
                        continue
                except Exception:
                    continue
            try:
                entry.callback(record)
            except Exception:
                pass

        if disp is not None:
            # The writer thread makes the text, so nothing the caller can still change may reach it.
            try:
                frozen = _freeze(record)
            except (ValueError, RecursionError):
                frozen = _sanitize_json_value(record)
            disp.enqueue(frozen, redact)

    @classmethod
    def _emit(
        cls,
        level: str,
        message: Any,
        *,
        exception: Optional[str] = None,
        logger: Optional[str] = None,
        stage: Optional[str] = None,
        elapsed_ms: Optional[float] = None,
        artifacts: Optional[Iterable[dict[str, Any]]] = None,
        fields: Optional[dict[str, Any]] = None,
    ) -> None:
        msg_str = str(message)
        lvl_ord = LEVEL_ORDER.get(level, 2)
        bt_dump_records: list[dict[str, Any]] = []

        with cls._lock:
            cfg = cls._config
            if not cfg.enabled or (not cls._sinks and cls._dispatcher is None and cls._bt_capacity <= 0):
                return
            resolved_logger = logger or cfg.application
            min_ord = cls._resolve_logger_min_level_locked(resolved_logger)
            should_emit = lvl_ord >= min_ord and (len(cls._sinks) > 0 or cls._dispatcher is not None)
            should_buffer = not should_emit and cls._bt_capacity > 0 and lvl_ord <= cls._bt_max_level
            if not should_emit and not should_buffer:
                return

            if should_emit and cfg.sampling_initial > 0:
                sec = int(time.monotonic())
                key = (level, msg_str)
                prev_sec, cnt = cls._sample_buckets.get(key, (-1, 0))
                if prev_sec != sec:
                    cnt = 1
                else:
                    cnt += 1
                cls._sample_buckets[key] = (sec, cnt)
                if len(cls._sample_buckets) > 4096:
                    cls._sample_buckets.clear()
                if cnt > cfg.sampling_initial:
                    if cfg.sampling_thereafter <= 0 or ((cnt - cfg.sampling_initial) % cfg.sampling_thereafter) != 0:
                        return

            merged: dict[str, Any] = dict(cls._global_props)
            sinks = list(cls._sinks)
            patchers = list(cls._patchers)
            disp = cls._dispatcher

        for frame in _SCOPE_VAR.get():
            merged.update(frame)
        if fields:
            merged.update(fields)

        if cfg.capture_caller and "CallerFile" not in merged:
            try:
                f = sys._getframe(2)
                merged["CallerFile"] = os.path.basename(f.f_code.co_filename)
                merged["CallerFunc"] = f.f_code.co_name
                merged["CallerLine"] = f.f_lineno
            except Exception:
                pass

        run_id = merged.get("RunId") or merged.get("runId") or cfg.run_id
        resolved_stage = stage or merged.get("Stage") or merged.get("stage")

        record: dict[str, Any] = {
            "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": level,
            "logger": resolved_logger,
            "message": msg_str,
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

        for p in patchers:
            try:
                p(record)
            except Exception:
                pass

        # Sinks and the backtrace buffer get the finished record in this thread; else the writer redacts too.
        in_caller = bool(sinks) or cls._bt_capacity > 0
        if in_caller:
            _redact_record(record, cfg)

        if should_buffer:
            with cls._lock:
                if cls._bt_capacity > 0:
                    cls._bt_buffer.append(record)
            return

        if lvl_ord >= 4 and cls._bt_capacity > 0 and cls._bt_auto_dump:
            with cls._lock:
                bt_dump_records = list(cls._bt_buffer)
                cls._bt_buffer.clear()

        cls._deliver(record, sinks, disp, redact=not in_caller)
        for bt in bt_dump_records:
            bt.setdefault("properties", {})["Backtrace"] = True
            cls._deliver(bt, sinks, disp)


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
            ex_str = _format_exception(record.exc_info[1], Log._config.diagnose_exceptions) if record.exc_info[1] else "".join(traceback.format_exception(*record.exc_info)).strip()
        Log._emit(
            level,
            self.format(record) if self.formatter else record.getMessage(),
            exception=ex_str,
            logger=record.name,
            fields={"LineNo": record.lineno, "Module": record.module},
        )
