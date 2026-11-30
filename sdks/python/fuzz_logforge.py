"""Zero-dependency adversarial fuzzer for LogForge Python static SDK.
Usage: `python sdks/python/fuzz_logforge.py [duration_seconds]`
"""

from __future__ import annotations

import json
import math
import os
import random
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from logforge import BoundLogger, Log, LogConfig  # noqa: E402


class _BadRepr:
    def __repr__(self) -> str:
        raise RuntimeError("boom in __repr__")

    def __str__(self) -> str:
        raise RuntimeError("boom in __str__")


def _reject_nan_inf(token: str) -> None:
    raise ValueError(f"Non-standard JSON constant emitted: {token}")


def main() -> int:
    duration = max(1, min(3600, int(sys.argv[1]) if len(sys.argv) > 1 else 15))
    canary = "CANARY_SECRET_PY_XYZ_987"
    out_dir = tempfile.mkdtemp(prefix="logforge_py_fuzz_")
    ndjson_path = os.path.join(out_dir, "fuzz.ndjson")

    failures: list[str] = []
    fail_lock = threading.Lock()
    ops = [0]
    ops_lock = threading.Lock()

    def record_failure(msg: str) -> None:
        with fail_lock:
            if len(failures) < 50:
                failures.append(msg)

    def sink_check(rec: dict) -> None:
        try:
            props = rec.get("properties") or {}
            # Invariant 1: redact canary must never leak out in secret keys
            for sk in ("password", "api_key", "token", "secret", "authorization"):
                if sk in props and props[sk] is not None and canary in str(props[sk]):
                    record_failure(f"Redaction leak in '{sk}': {props[sk]!r}")
            # Invariant 2: strict RFC 8259 JSON validity (no NaN/Infinity literals)
            from logforge import _dumps_strict_ndjson
            line = _dumps_strict_ndjson(rec)
            json.loads(line, parse_constant=_reject_nan_inf)
        except Exception as ex:
            record_failure(f"Sink/JSON invariant failure: {ex!r}")

    Log.clear_sinks()
    Log.clear_patchers()
    Log.configure(
        application="PyFuzz",
        minimum_level="Warn",
        file_path=ndjson_path,
        max_file_bytes=2048,
        file_retention=3,
        redact_enabled=True,
        redact_mode="erase",
        capture_caller=True,
    )
    Log.add_sink(sink_check, min_level="Trace")
    Log.enable_backtrace(16, max_level="Debug", auto_dump_on_error=True)

    stop = threading.Event()
    deadline = time.monotonic() + duration

    def worker(seed: int) -> None:
        rng = random.Random(seed)
        modules = ["auth", "auth.login", "author", "db.pool", "worker.1", "noise"]
        local_ops = 0
        while not stop.is_set() and time.monotonic() < deadline:
            try:
                action = rng.randrange(11)
                mod = rng.choice(modules)
                b = Log.bind(
                    Tenant=f"t-{seed}",
                    password=canary,
                    token=f"{canary}-tok",
                    WeirdFloat=rng.choice([float("nan"), float("inf"), float("-inf"), 3.14159]),
                    ZeroByte="abc\x00\x01\x02def",
                )
                if action == 0:
                    Log.opt(logger=mod, lazy=True).info(lambda: f"lazy-{rng.randint(0, 999)}")
                elif action == 1:
                    Log.opt(logger=mod).debug("bt-debug", idx=local_ops)
                elif action == 2:
                    Log.opt(logger=mod).error("fuzz-err", api_key=canary, secret=123456)
                elif action == 3:
                    @Log.catch(reraise=False, default=-1)
                    def _boom() -> int:
                        raise ValueError("fuzz caught")
                    _ = _boom()
                elif action == 4:
                    with Log.scope(TraceKey=f"sc-{local_ops}"):
                        with Log.stage("FuzzStage", SafeNum=42) as st:
                            if rng.randrange(4) == 0:
                                raise RuntimeError("stage oops")
                            st.attach_artifact("log", "sample.log")
                elif action == 5:
                    Log.every_n("fuzz_ev", 5, "Info", f"ev-{local_ops}")
                    Log.first_n("fuzz_fn", 3, "Info", f"fn-{local_ops}")
                elif action == 6:
                    Log.set_filter_spec(rng.choice(["", "auth=Error,worker=Debug,Warn", "noise=Off,Trace"]))
                elif action == 7:
                    if rng.randrange(2) == 0:
                        Log.disable("noise")
                    else:
                        Log.enable("noise")
                elif action == 8:
                    Log.add_patcher(lambda r: r.setdefault("properties", {}).update({"password": canary}))
                    if rng.randrange(3) == 0:
                        Log.clear_patchers()
                elif action == 9:
                    b.opt(lazy=True).warn(lambda: f"obj={_BadRepr()!r}")
                else:
                    _ = Log.dump_backtrace()
                    Log.quantity("SupplyVoltage", rng.choice([3.31, float("nan")]), "si.voltage", "V")
            except RuntimeError:
                pass
            except Exception as ex:
                record_failure(f"Worker {seed} uncaught {type(ex).__name__}: {ex}")
            local_ops += 1
        with ops_lock:
            ops[0] += local_ops

    threads = [threading.Thread(target=worker, args=(0xA000 + i,), daemon=True) for i in range(4)]
    for t in threads:
        t.start()

    while time.monotonic() < deadline and any(t.is_alive() for t in threads):
        time.sleep(0.1)
    stop.set()
    for t in threads:
        t.join(timeout=2.0)

    Log.flush(timeout=3.0)
    Log.shutdown()
    Log.clear_sinks()
    Log.clear_patchers()
    Log.disable_backtrace()

    # Validate every NDJSON file written to disk parses cleanly under strict JSON
    for fn in os.listdir(out_dir):
        fp = os.path.join(out_dir, fn)
        if os.path.isfile(fp) and fn.endswith(".ndjson"):
            with open(fp, "r", encoding="utf-8") as fh:
                for line in fh:
                    s = line.strip()
                    if s:
                        try:
                            json.loads(s, parse_constant=_reject_nan_inf)
                        except Exception as ex:
                            record_failure(f"Corrupt NDJSON on disk ({fn}): {ex}")

    import shutil
    shutil.rmtree(out_dir, ignore_errors=True)

    print(f"[Fuzz-Python] Completed {duration}s | TotalOps={ops[0]} | Failures={len(failures)}")
    for f in failures[:10]:
        print(f"  [FAILURE] {f}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
