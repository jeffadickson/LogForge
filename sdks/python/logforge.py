"""Static-only structured logger SDK for LogForge (Python 3.10+), on LogForge's own C library and nothing else.
Includes zero-eval disabled fast paths, SharpUnits physical quantities,
Loguru-style ergonomics (bind, catch, opt, patch, enable/disable, retention/compression, diagnose),
plus industry flagship features: spdlog backtrace ring-buffer, pino secret redaction,
glog every_n/first_n, zap sampling, and EnvFilter (LOGFORGE_FILTER).
"""

from __future__ import annotations

import asyncio
import atexit
import codecs
from collections import deque
import contextvars
import ctypes
import dataclasses
import datetime
import functools
import hashlib
import hmac
import inspect
import json
import logging
import math
import mimetypes
import os
import platform
import re
import secrets
import socket
import struct
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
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

_EFFECTIVE_MIN_LEVEL: int = 99
_EPOCH = datetime.datetime(1970, 1, 1)
_output = threading.local()  # .busy while this thread prints or posts for the library. What is logged by that would go round in circles.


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
    writer_priority: str = "normal"  # "low" | "lowest" | "below_normal" | "normal"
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
    queue_max_bytes: int = 4 * 1024 * 1024
    when_full: str = "drop_oldest"  # "drop_oldest" | "wait"


def _infer_mime(kind: str, path: str) -> str:
    guessed, _ = mimetypes.guess_type(path)
    if guessed:
        return guessed
    if kind == "screenshot":
        return "image/png"
    if kind == "playwright_trace":
        return "application/zip"
    return "application/octet-stream"


def _is_in_module(name: str, module: str) -> bool:
    """Both in lower case. `net*` takes every name that starts like that, `*net*` every name with it."""
    if module.endswith("*"):
        start = module[:-1]
        return start[1:] in name if start.startswith("*") else name.startswith(start)
    return name.startswith(module) and (len(name) == len(module) or name[len(module)] in ".:/")


def _name_of(properties: dict[str, Any], *keys: str) -> Optional[str]:
    """The text of the first of these properties that is there."""
    value = next((properties[key] for key in keys if key in properties), None)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value) if isinstance(value, (str, int, float)) else None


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
    if isinstance(raw, bool):
        s = "true" if raw else "false"
    elif isinstance(raw, (dict, list, tuple)):
        s = json.dumps(_sanitize_json_value(raw), default=str, separators=(",", ":"), ensure_ascii=False)
    else:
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


def _sanitize_json_value(val: Any, depth: int = 0) -> Any:
    """A copy that ends at some depth, for values that contain themselves."""
    if depth >= 16:
        return str(val)
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {str(k): _sanitize_json_value(v, depth + 1) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(x, depth + 1) for x in val]
    return val


class _CText(ctypes.Structure):
    _fields_ = [("data", ctypes.c_char_p), ("size", ctypes.c_size_t)]


class _CItems(ctypes.Structure):
    """Text that comes from the library. It may hold zeros, so it isn't a c_char_p."""

    _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t)]


class _CField(ctypes.Structure):
    """Only for packed fields. Any other value would need the union of logforge_c.h, which has the same size."""

    _fields_ = [("key", _CText), ("type", ctypes.c_int32), ("value", _CText)]


class _CArtifact(ctypes.Structure):
    _fields_ = [("kind", _CText), ("path", _CText), ("label", _CText), ("mime_type", _CText)]


class _CEvent(ctypes.Structure):
    _fields_ = [
        ("level", ctypes.c_int32),
        ("has_elapsed", ctypes.c_int32),
        ("elapsed_ms", ctypes.c_double),
        ("message", _CText),
        ("exception", _CText),
        ("logger", _CText),
        ("stage", _CText),
        ("fields", ctypes.POINTER(_CField)),
        ("field_count", ctypes.c_size_t),
        ("artifacts", ctypes.POINTER(_CArtifact)),
        ("artifact_count", ctypes.c_size_t),
        ("thread_id", ctypes.c_uint64),
        ("time_ns", ctypes.c_int64),
    ]


class _CRecord(ctypes.Structure):
    _fields_ = [
        ("level", ctypes.c_int32),
        ("has_elapsed", ctypes.c_int32),
        ("process_id", ctypes.c_int64),
        ("elapsed_ms", ctypes.c_double),
        ("timestamp_utc", _CText),
        ("logger", _CText),
        ("message", _CText),
        ("exception", _CText),
        ("run_id", _CText),
        ("machine", _CText),
        ("application", _CText),
        ("stage", _CText),
        ("fields", ctypes.POINTER(_CField)),
        ("field_count", ctypes.c_size_t),
        ("artifacts", ctypes.POINTER(_CArtifact)),
        ("artifact_count", ctypes.c_size_t),
        ("thread_id", ctypes.c_uint64),
    ]


_COutput = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, _CItems)
_CSink = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(_CRecord))


class _CConfig(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        *[
            (name, _CText)
            for name in (
                "application", "machine", "run_id", "file_path", "spool_dir", "tcp_endpoint", "udp_endpoint",
                "http_endpoint", "filter_spec", "redact_hmac_key",
            )
        ],
        ("redact_keys", ctypes.POINTER(_CText)),
        ("redact_key_count", ctypes.c_size_t),
        *[
            (name, ctypes.c_uint64)
            for name in (
                "max_file_bytes", "file_retention", "max_total_bytes", "circular_max_bytes", "circular_segments",
                "max_spool_bytes", "queue_capacity", "queue_max_bytes", "file_buffer_bytes", "sampling_initial",
                "sampling_thereafter",
            )
        ],
        ("max_age_days", ctypes.c_uint32),
        ("flush_interval_ms", ctypes.c_uint32),
        *[
            (name, ctypes.c_int32)
            for name in (
                "minimum_level", "roll_interval", "writer_priority", "when_full", "redact_mode", "enabled",
                "console_enabled", "console_pretty", "console_colorize", "compress_rotated_files", "redact_enabled",
                "flush_on_exit", "zip_rotated_files",
            )
        ],
        ("console_output", _COutput),
        ("http_output", _COutput),
        ("output_user", ctypes.c_void_p),
    ]


_NO_TEXT = _CText(None, 0)
_NULL, _BOOL, _INT, _FLOAT, _TEXT, _LIST, _MAP, _PACKED = 0, 1, 2, 3, 4, 6, 7, 8


def _utf8(text: Any) -> bytes:
    raw = text if isinstance(text, str) else str(text)
    try:
        return raw.encode("utf-8")
    except UnicodeEncodeError:  # Half of a surrogate pair, which UTF-8 can't hold
        return raw.encode("utf-8", "backslashreplace")


def _c_text(text: Any) -> _CText:
    if text is None:
        return _NO_TEXT
    data = _utf8(text)
    return _CText(data, len(data))


def _pack_fields(pairs: Iterable[tuple[Any, Any]], form: list[str], numbers: list[Any], texts: list[bytes], parents: tuple[int, ...]) -> None:
    """Adds the entries of an LF_PACKED field, which logforge_c.h describes."""
    for key, val in pairs:
        name = _utf8(key if key is not None else "null")
        texts.append(name)
        kind = type(val)
        if kind is str:
            data = _utf8(val)
            texts.append(data)
            form.append("iiq")
            numbers += (_TEXT, len(name), len(data))
        elif kind is int and -0x8000000000000000 <= val <= 0x7FFFFFFFFFFFFFFF:
            form.append("iiq")
            numbers += (_INT, len(name), val)
        elif kind is float:
            form.append("iid")
            numbers += (_FLOAT, len(name), val)
        elif kind is bool or val is None:
            form.append("iiq")
            numbers += (_NULL if val is None else _BOOL, len(name), bool(val))
        elif isinstance(val, (dict, list, tuple)):
            if id(val) in parents:
                raise ValueError("circular reference")
            is_map = isinstance(val, dict)
            form.append("iiq")
            numbers += (_MAP if is_map else _LIST, len(name), len(val))
            items = val.items() if is_map else [("", item) for item in val]
            _pack_fields(items, form, numbers, texts, parents + (id(val),))
        else:
            if isinstance(val, float):
                form.append("iid")
                numbers += (_FLOAT, len(name), float(val))
                continue
            is_int = isinstance(val, int) and -0x8000000000000000 <= val <= 0x7FFFFFFFFFFFFFFF
            if is_int:
                form.append("iiq")
                numbers += (_INT, len(name), int(val))
                continue
            data = _utf8(int(val) if isinstance(val, int) else val)
            texts.append(data)
            form.append("iiq")
            numbers += (_TEXT, len(name), len(data))


def _c_properties(props: dict[str, Any]) -> _CField:
    form: list[str] = ["=q"]
    numbers: list[Any] = [0]
    texts: list[bytes] = [b""]
    try:
        _pack_fields(props.items(), form, numbers, texts, ())
    except (ValueError, RecursionError, RuntimeError):  # In itself, too deep, or changed by another thread meanwhile
        form, numbers, texts = ["=q"], [0], [b""]
        _pack_fields(_sanitize_json_value(props).items(), form, numbers, texts, ())
    numbers[0] = len(form) - 1
    texts[0] = struct.pack("".join(form), *numbers)
    block = b"".join(texts)
    return _CField(_NO_TEXT, _PACKED, (block, len(block)))


def _c_artifacts(artifacts: Iterable[dict[str, Any]]) -> Any:
    items = [
        (_c_text(a.get("kind") or ""), _c_text(a.get("path") or ""), _c_text(a.get("label")), _c_text(a.get("mimeType")))
        for a in artifacts
    ]
    return (_CArtifact * len(items))(*items)


class _Library:
    """LogForge's C library (sdks/c), which owns the queue, the writer thread, the files and the connections."""

    ABI_VERSION = 3
    _loaded: Optional["_Library"] = None
    _lock = threading.Lock()

    def __init__(self, path: str) -> None:
        slow = ctypes.CDLL(path)  # Lets other Python threads run during the call
        if slow.lf_abi_version() != self.ABI_VERSION:
            raise OSError(f"{path} is version {slow.lf_abi_version()} of the library, and this is made for {self.ABI_VERSION}")
        # Copying a record takes less time than giving up the interpreter's lock and getting it back. It also means
        # that no thread is inside such a call when the process is forked.
        quick = ctypes.PyDLL(path)
        self.path = path
        self.config_init = self._function(slow.lf_config_init, None, ctypes.POINTER(_CConfig))
        self.configure = self._function(slow.lf_configure, ctypes.c_int32, ctypes.POINTER(_CConfig))
        self.clear_filters = self._function(slow.lf_clear_filters, None)
        self.set_run_id = self._function(slow.lf_set_run_id, None, _CText)
        self.flush = self._function(slow.lf_flush, ctypes.c_int32, ctypes.c_uint32)
        self.shutdown = self._function(slow.lf_shutdown, None)
        self.dropped_count = self._function(quick.lf_dropped_count, ctypes.c_uint64)
        self.after_fork = self._function(quick.lf_after_fork, None)
        self.log = self._function(quick.lf_log, None, ctypes.POINTER(_CEvent))
        self.write_record = self._function(quick.lf_write_record, None, ctypes.POINTER(_CRecord))
        self.log_and_wait = self._function(slow.lf_log, None, ctypes.POINTER(_CEvent))
        self.write_record_and_wait = self._function(slow.lf_write_record, None, ctypes.POINTER(_CRecord))
        self.now = self._function(quick.lf_now, ctypes.c_int64)
        self._record_to_json = self._function(slow.lf_record_to_json, _CItems, ctypes.POINTER(_CRecord))
        self._free = self._function(quick.lf_free, None, _CItems)
        self._add_sink = self._function(
            slow.lf_add_sink, ctypes.c_uint64, _CSink, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int32, ctypes.c_int32
        )
        self._remove_sink = self._function(slow.lf_remove_sink, ctypes.c_int32, ctypes.c_uint64)
        self._sinks: dict[int, tuple[int, _SinkEntry]] = {}
        self._sink = _CSink(self._call_sink)  # One for all sinks, because the library's thread may still call it for a removed one

    def add_sink(self, sink: "_SinkEntry") -> None:
        native_id = self._add_sink(self._sink, sink.sink_id, None, sink.min_level, 0)
        self._sinks[sink.sink_id] = (native_id, sink)

    def remove_sink(self, sink: "_SinkEntry") -> None:
        """First gives it what was logged for it before, for up to 5 seconds."""
        self._remove_sink(self._sinks[sink.sink_id][0])
        del self._sinks[sink.sink_id]

    def _call_sink(self, sink_id: int, record: Any) -> None:
        try:
            _, sink = self._sinks.get(sink_id, (0, None))
            if sink is None:
                return
            text = self._record_to_json(record)
            try:
                made = json.loads(ctypes.string_at(text.data, text.size).decode("utf-8", "replace"))
            finally:
                self._free(text)
            sink.call({**_EMPTY_RECORD, **made})
        except Exception:
            pass

    @staticmethod
    def _function(function: Any, result: Any, *arguments: Any) -> Any:
        function.restype = result
        function.argtypes = arguments
        return function

    @staticmethod
    def _candidates() -> list[str]:
        given = os.environ.get("LOGFORGE_C_LIBRARY")
        if given:
            return [given]
        system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)
        machine = platform.machine().lower()
        processor = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
        file = {"windows": "logforge_c.dll", "macos": "liblogforge_c.dylib"}.get(system, "liblogforge_c.so")
        here = os.path.dirname(os.path.abspath(__file__))
        return [
            os.path.join(here, "logforge_native", file),  # As installed
            os.path.join(here, os.pardir, "c", "lib", f"{system}-{processor}", file),  # In the repository
        ]

    @classmethod
    def load(cls) -> "_Library":
        with cls._lock:
            if cls._loaded is None:
                problems = []
                for path in cls._candidates():
                    try:
                        if not os.path.exists(path):
                            raise OSError(f"{path} doesn't exist")
                        cls._loaded = cls(path)
                        break
                    except (OSError, AttributeError) as exc:
                        problems.append(str(exc))
                else:
                    raise RuntimeError(
                        "LogForge writes files, the console and connections with its C library, and there is none for this "
                        "system. Build it with `python sdks/c/build.py --local` in LogForge's repository and set "
                        "LOGFORGE_C_LIBRARY to the file. Sinks with thread=\"caller\" work without it. Tried: " + "; ".join(problems)
                    )
            return cls._loaded

    @classmethod
    def precise_time(cls) -> int:
        """Nanoseconds since 1970. Python's own clock only moves every 16 ms on Windows before version 3.13."""
        return cls._loaded.now() if cls._loaded is not None else time.time_ns()


def _escape_for_json(problem: UnicodeError) -> tuple[str, int]:
    """Writes characters that an encoding lacks as JSON does, so that the line stays valid JSON."""
    if not isinstance(problem, UnicodeEncodeError):
        raise problem
    units = problem.object[problem.start:problem.end].encode("utf-16-be", "surrogatepass")
    return "".join(f"\\u{units[i]:02x}{units[i + 1]:02x}" for i in range(0, len(units), 2)), problem.end


codecs.register_error("logforge_json_escape", _escape_for_json)


class _Writer:
    """Hands records to the C library. Levels, scopes, sinks and patchers stay in Python."""

    def __init__(self, config: LogConfig) -> None:
        self._lib = _Library.load()
        self._config = config
        self._print_failed = False
        waits = config.when_full.strip().lower() == "wait"
        self._log = self._lib.log_and_wait if waits else self._lib.log
        self._write_record = self._lib.write_record_and_wait if waits else self._lib.write_record

        c = _CConfig()
        self._lib.config_init(c)
        for name in ("application", "machine", "tcp_endpoint", "udp_endpoint", "http_endpoint"):
            setattr(c, name, _c_text(getattr(config, name) or None))
        c.run_id = _c_text(config.run_id)
        c.file_path = _c_text(os.fspath(config.file_path) if config.file_path else None)
        c.spool_dir = _c_text(os.fspath(config.spool_dir) if config.spool_dir else None)
        c.redact_hmac_key = _c_text(config.redact_hmac_key or "logforge-default-redaction-key")
        keys = [_c_text(key) for key in config.redact_keys]
        c.redact_keys = (_CText * len(keys))(*keys)
        c.redact_key_count = len(keys)
        for name in (
            "max_file_bytes", "file_retention", "max_total_bytes", "circular_max_bytes", "circular_segments",
            "max_spool_bytes", "queue_capacity", "queue_max_bytes", "file_buffer_bytes", "max_age_days", "flush_interval_ms",
        ):
            setattr(c, name, max(0, int(getattr(config, name) or 0)))
        c.minimum_level = 0  # Python has already decided
        c.roll_interval = {"hourly": 1, "daily": 2}.get((config.roll_interval or "none").strip().lower(), 0)
        c.writer_priority = {"low": 0, "lowest": 0, "below_normal": 1, "below-normal": 1, "belownormal": 1}.get(
            (config.writer_priority or "normal").strip().lower(), 2
        )
        c.when_full = 1 if waits else 0
        mode = (config.redact_mode or "erase").strip().lower()
        c.redact_mode = {"mask": 1, "hmac": 2, "hmachash": 2, "hmac_hash": 2}.get(mode, 0)
        c.enabled = 1
        # Two outputs stay in Python: sys.stdout, which Jupyter and redirect_stdout replace, and https, which the library
        # doesn't have. The library's thread calls these, so they must live as long as the writer.
        self._outputs = [_COutput(self._print), _COutput(self._post)]
        if config.console_enabled:
            c.console_output = self._outputs[0]
        if (config.http_endpoint or "").strip().lower().startswith("https:"):
            c.http_output = self._outputs[1]
        c.console_enabled = bool(config.console_enabled)
        c.console_pretty = bool(config.console_pretty)
        c.console_colorize = bool(config.console_colorize)
        c.compress_rotated_files = bool(config.file_compression)
        c.zip_rotated_files = config.file_compression is not None and config.file_compression.strip().lower() == "zip"
        c.redact_enabled = bool(config.redact_enabled)
        c.flush_on_exit = 0  # Log.configure registers Log.shutdown
        if not self._lib.configure(c):
            raise RuntimeError("LogForge's C library refused the configuration")
        self._lib.clear_filters()

    def _print(self, _user: Any, text: _CItems) -> int:
        _output.busy = True
        try:
            if sys.stdout is not None:
                shown = ctypes.string_at(text.data, text.size).decode("utf-8", "replace")
                # A file or pipe on Windows often takes only cp1252. Escape what it lacks, or the whole batch would be lost.
                encoding = getattr(sys.stdout, "encoding", None)
                if encoding:
                    shown = shown.encode(encoding, "logforge_json_escape").decode(encoding)
                sys.stdout.write(shown)
                sys.stdout.flush()
            return 1
        except Exception as problem:
            self._report_failed_print(problem)
            return 0
        finally:
            _output.busy = False

    def _report_failed_print(self, problem: Exception) -> None:
        """Once for each configuration, on stderr: the lines are lost on the console, not in files and connections."""
        if self._print_failed:
            return
        self._print_failed = True
        try:
            print(f"LogForge: lines could not be written to sys.stdout: {problem!r}", file=sys.stderr, flush=True)
        except Exception:
            pass

    def _post(self, _user: Any, text: _CItems) -> int:
        _output.busy = True
        try:
            request = urllib.request.Request(
                self._config.http_endpoint or "",
                data=ctypes.string_at(text.data, text.size),
                headers={"Content-Type": "application/x-ndjson"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5.0) as response:
                return 1 if 200 <= response.status < 300 else 0
        except Exception:
            return 0
        finally:
            _output.busy = False

    @property
    def dropped_count(self) -> int:
        return self._lib.dropped_count()

    def log(
        self,
        level: int,
        message: str,
        logger: str,
        exception: Optional[str],
        stage: Optional[str],
        elapsed_ms: Optional[float],
        artifacts: Optional[Iterable[dict[str, Any]]],
        properties: dict[str, Any],
        time_ns: int,
    ) -> None:
        """A record that nothing in Python has to see. The library completes it and removes the secrets."""
        text, name = _utf8(message), _utf8(logger)
        event = _CEvent(level, 0, 0.0, (text, len(text)), _NO_TEXT, (name, len(name)))
        if properties:
            event.fields = ctypes.pointer(_c_properties(properties))
            event.field_count = 1
        if exception is not None:
            event.exception = _c_text(exception)
        if stage is not None:
            event.stage = _c_text(stage)
        if elapsed_ms is not None:
            event.has_elapsed = 1
            event.elapsed_ms = elapsed_ms
        if artifacts:
            items = _c_artifacts(artifacts)
            event.artifacts = items
            event.artifact_count = len(items)
        event.thread_id = threading.get_ident()
        event.time_ns = time_ns
        self._log(event)

    def write(self, record: dict[str, Any]) -> None:
        """A finished record, for the sinks on the library's thread and the outputs."""
        fields = _c_properties(record.get("properties") or {})
        artifacts = _c_artifacts(record.get("artifacts") or ())
        elapsed_ms = record.get("elapsedMs")
        c = _CRecord(
            level=min(max(LEVEL_ORDER.get(str(record.get("level", "Info")), 2), 0), 5),
            has_elapsed=elapsed_ms is not None,
            process_id=record.get("processId") or 0,
            elapsed_ms=elapsed_ms or 0.0,
            fields=ctypes.pointer(fields),
            field_count=1,
            artifacts=artifacts,
            artifact_count=len(artifacts),
            thread_id=record.get("threadId") or 0,
        )
        for name, key in (("timestamp_utc", "timestampUtc"), ("logger", "logger"), ("message", "message"),
                          ("machine", "machine"), ("application", "application")):
            setattr(c, name, _c_text(record.get(key) or ""))
        for name, key in (("exception", "exception"), ("run_id", "runId"), ("stage", "stage")):
            setattr(c, name, _c_text(record.get(key)))
        self._write_record(c)

    def set_run_id(self, run_id: Optional[str]) -> None:
        self._lib.set_run_id(_c_text(run_id))

    def flush(self, timeout: float = 5.0) -> bool:
        return bool(self._lib.flush(min(max(0, int(timeout * 1000)), 0xFFFFFFFF)))

    def shutdown(self) -> None:
        """Writes everything that waits and ends the writer thread."""
        self._lib.shutdown()

    def after_fork_in_child(self) -> None:
        self._lib.after_fork()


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
    in_call: bool = False

    def call(self, record: dict[str, Any]) -> None:
        if LEVEL_ORDER.get(str(record.get("level", "Info")), 2) < self.min_level:
            return
        try:
            if self.filter_fn is None or self.filter_fn(record):
                self.callback(record)
        except Exception:
            pass


# What a sink's record has even if it is empty
_EMPTY_RECORD: dict[str, Any] = {
    "timestampUtc": "", "level": "Info", "logger": "", "message": "", "runId": None, "machine": "", "application": "",
    "processId": 0, "threadId": 0, "stage": None, "elapsedMs": None, "exception": None, "properties": {}, "artifacts": [],
}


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
    _dispatcher: Optional[_Writer] = None
    _bt_capacity: int = 0
    _bt_max_level: int = 1
    _bt_auto_dump: bool = True
    _bt_buffer: deque[dict[str, Any]] = deque()
    _every_counters: dict[str, int] = {}
    _sample_buckets: dict[tuple[str, str], tuple[int, int]] = {}

    @staticmethod
    def _has_outputs(cfg: LogConfig) -> bool:
        return any([cfg.console_enabled, cfg.file_path, cfg.tcp_endpoint, cfg.udp_endpoint, cfg.http_endpoint])

    @classmethod
    def _anyone_listens_locked(cls) -> bool:
        return bool(cls._sinks) or (cls._dispatcher is not None and cls._has_outputs(cls._config))

    @classmethod
    def _start_writer_if_needed_locked(cls) -> None:
        cfg = cls._config
        in_writer = any(not sink.in_call for sink in cls._sinks)
        if not cfg.enabled or cls._dispatcher is not None or not (in_writer or cls._has_outputs(cfg)):
            return
        cls._dispatcher = _Writer(cfg)
        calls_python = in_writer or cfg.console_enabled or cfg.http_endpoint  # Not once Python has ended
        if (cfg.flush_on_exit or calls_python) and not getattr(cls, "_exit_hook_installed", False):
            cls._exit_hook_installed = True
            atexit.register(cls.shutdown)

    @classmethod
    def _stop_writer(cls) -> None:
        """Without the lock, because a sink that is still running may be logging."""
        with cls._lock:
            disp = cls._dispatcher
            cls._dispatcher = None
        if disp is not None:
            disp.shutdown()

    @classmethod
    def _recompute_effective_level(cls) -> None:
        global _EFFECTIVE_MIN_LEVEL
        if not cls._config.enabled or (not cls._anyone_listens_locked() and cls._bt_capacity <= 0):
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
            if not pref or _is_in_module(name_l, pref):
                return 99

        best_len = -1
        best_ord: Optional[int] = None
        for mod, lvl in cls._env_rules.items():
            if _is_in_module(name_l, mod) and len(mod) > best_len:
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
        if not enabled:
            cls._stop_writer()
        with cls._lock:
            cls._config.enabled = enabled
            cls._start_writer_if_needed_locked()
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
        writer_priority: str = "normal",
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
        queue_max_bytes: int = 4 * 1024 * 1024,
        when_full: str = "drop_oldest",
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
            queue_max_bytes=queue_max_bytes,
            when_full=when_full,
        )
        cls._stop_writer()
        with cls._lock:
            cls._dispatcher = None  # If another thread was faster, the library ends its writer below
            cls._config = cfg
            cls._parse_filter_spec_locked(cfg.filter_spec)
            cls._recompute_effective_level()
            cls._start_writer_if_needed_locked()
            cls._recompute_effective_level()

    @classmethod
    def add_sink(
        cls,
        sink: Callable[[dict[str, Any]], None],
        *,
        min_level: str = "Trace",
        filter_fn: Optional[Callable[[dict[str, Any]], bool]] = None,
        thread: str = "writer",
    ) -> int:
        """The sink and its filter run on LogForge's thread, shortly after the call, and get the record as a file does.
        Log.flush() waits for them. With thread="caller" they run in the logging call, which then has to complete the record."""
        if thread not in ("writer", "caller"):
            raise ValueError(f'thread must be "writer" or "caller", not {thread!r}')
        in_call = thread == "caller"
        library = None if in_call else _Library.load()
        with cls._lock:
            sid = cls._next_sink_id
            cls._next_sink_id += 1
            entry = _SinkEntry(sid, sink, _parse_level_ord(min_level, 0), filter_fn, in_call)
            cls._sinks.append(entry)
            cls._start_writer_if_needed_locked()
            if library is not None:
                library.add_sink(entry)
            cls._recompute_effective_level()
            return sid

    @classmethod
    def _remove_sinks(cls, matches: Callable[[_SinkEntry], bool]) -> bool:
        with cls._lock:
            removed = [s for s in cls._sinks if matches(s)]
            cls._sinks = [s for s in cls._sinks if not matches(s)]
            cls._recompute_effective_level()
        for sink in removed:
            if not sink.in_call:
                _Library.load().remove_sink(sink)
        return bool(removed)

    @classmethod
    def remove_sink(cls, sink: Callable[[dict[str, Any]], None]) -> None:
        """First gives the sink what was logged for it before. Don't hold a lock that the sink takes."""
        cls._remove_sinks(lambda s: s.callback == sink)

    @classmethod
    def remove_sink_by_id(cls, sink_id: int) -> bool:
        return cls._remove_sinks(lambda s: s.sink_id == sink_id)

    @classmethod
    def clear_sinks(cls) -> None:
        cls._remove_sinks(lambda _: True)
        with cls._lock:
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
            if cls._dispatcher is not None:
                cls._dispatcher.set_run_id(run_id)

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
        rendered = re.sub(r"\{([^{}]*)\}", lambda m: str(fields[m[1]]) if m[1] in fields else m[0], template)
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
        cls._stop_writer()
        with cls._lock:
            cls._recompute_effective_level()

    @classmethod
    def _deliver(
        cls,
        record: dict[str, Any],
        sinks: list[_SinkEntry],
        disp: Optional[_Writer],
    ) -> None:
        for entry in sinks:
            if entry.in_call or disp is None:
                entry.call(record)
        if disp is not None:
            disp.write(record)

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
        time_ns = _Library.precise_time()  # First, so that nothing here makes it late
        if getattr(_output, "busy", False):
            return
        msg_str = str(message)
        lvl_ord = LEVEL_ORDER.get(level, 2)
        bt_dump_records: list[dict[str, Any]] = []

        with cls._lock:
            cfg = cls._config
            if not cfg.enabled or (not cls._anyone_listens_locked() and cls._bt_capacity <= 0):
                return
            resolved_logger = logger or cfg.application
            min_ord = cls._resolve_logger_min_level_locked(resolved_logger)
            should_emit = lvl_ord >= min_ord and cls._anyone_listens_locked()
            should_buffer = not should_emit and cls._bt_capacity > 0 and lvl_ord <= cls._bt_max_level
            if not should_emit and not should_buffer:
                return

            if should_emit and cfg.sampling_initial > 0 and level != "Fatal":
                sec = int(time.monotonic())
                key = (level, resolved_logger, msg_str)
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

        needed_here = any(sink.in_call and lvl_ord >= sink.min_level for sink in sinks)
        if not needed_here and not patchers and disp is not None and not should_buffer and cls._bt_capacity <= 0:
            disp.log(lvl_ord, msg_str, resolved_logger, exception, stage, elapsed_ms, artifacts, merged, time_ns)
            return

        run_id = _name_of(merged, "RunId", "runId") or cfg.run_id
        resolved_stage = stage or _name_of(merged, "Stage", "stage")

        record: dict[str, Any] = {
            "timestampUtc": (_EPOCH + datetime.timedelta(microseconds=time_ns // 1000)).isoformat(timespec="microseconds") + "Z",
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

        cls._deliver(record, sinks, disp)
        for bt in bt_dump_records:
            bt.setdefault("properties", {})["Backtrace"] = True
            cls._deliver(bt, sinks, disp)


def _after_fork_in_child() -> None:
    Log._lock.release()
    writer = Log._dispatcher
    if writer is not None:
        writer.after_fork_in_child()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=Log._lock.acquire, after_in_parent=Log._lock.release, after_in_child=_after_fork_in_child
    )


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
