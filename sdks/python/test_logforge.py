import datetime
import asyncio
import contextlib
import datetime
import io
import json
import logging
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

from logforge import Log, LogConfig, LogForgeHandler


class _TcpLineCollector(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        for raw in self.rfile:
            line = raw.decode("utf-8").strip()
            if line:
                self.server.lines.append(line)  # type: ignore[attr-defined]


class _ThreadedTcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler_class):
        self.lines: list[str] = []
        super().__init__(server_address, handler_class)


class PythonLogForgeTests(unittest.TestCase):
    def tearDown(self) -> None:
        Log.clear_sinks()
        Log.shutdown()

    def test_levels_scopes_stage_and_artifacts(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyWorker", machine="PY-BOX", run_id="run-py-1")
        Log.add_sink(captured.append)

        with Log.scope(ClipNumber=42, PageId="page-py"):
            with Log.stage("CaptureClip", RequestId="req-py-1") as st:
                time.sleep(0.015)
                st.attach_artifact("screenshot", "/tmp/py-shot.png", "Frame 42")
            Log.playwright_trace("Trace saved", "/tmp/py-trace.zip", ClipNumber=42)

        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 2)
        stage_ev, trace_ev = captured[0], captured[1]
        self.assertEqual(stage_ev["runId"], "run-py-1")
        self.assertEqual(stage_ev["stage"], "CaptureClip")
        self.assertGreaterEqual(stage_ev["elapsedMs"], 10.0)
        self.assertEqual(stage_ev["properties"]["ClipNumber"], 42)
        self.assertEqual(stage_ev["artifacts"][0]["kind"], "screenshot")
        self.assertEqual(trace_ev["artifacts"][0]["kind"], "playwright_trace")

    def test_correlation_metric_and_timed_decorator(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyFlagship", machine="PY-BOX", run_id="run-py-flag")
        Log.add_sink(captured.append)

        @Log.timed("ComputeFrame", ClipNumber=77)
        def work(x: int) -> int:
            Log.metric("FrameBudget", 16.4, unit="ms", ClipNumber=77)
            return x * 2

        with Log.correlation():
            self.assertEqual(work(21), 42)

        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 2)
        metric_ev, stage_ev = captured[0], captured[1]
        self.assertIn("TraceId", metric_ev["properties"])
        self.assertIn("SpanId", metric_ev["properties"])
        self.assertEqual(metric_ev["properties"]["MetricName"], "FrameBudget")
        self.assertEqual(metric_ev["properties"]["MetricUnit"], "ms")
        self.assertEqual(stage_ev["stage"], "ComputeFrame")
        self.assertIsNotNone(stage_ev["elapsedMs"])

    def test_disabled_fast_path_lazy_lambda_and_auto_off(self) -> None:
        Log.clear_sinks()
        Log.configure(enabled=True, minimum_level="Trace")
        self.assertFalse(Log.is_enabled("Info"), "Auto-off expected when 0 sinks/transports.")

        evals = 0

        def expensive() -> str:
            nonlocal evals
            evals += 1
            return "heavy"

        for _ in range(10000):
            Log.debug(expensive)
            with Log.stage("Hot"):
                pass

        self.assertEqual(evals, 0)

        captured: list[dict] = []
        Log.add_sink(captured.append)
        self.assertTrue(Log.is_enabled("Debug"))
        Log.set_enabled(False)
        Log.info(expensive)
        self.assertEqual(evals, 0)

        Log.set_enabled(True)
        Log.set_minimum_level("Warn")
        Log.info(expensive)
        self.assertEqual(evals, 0)
        Log.warn(expensive)
        self.assertEqual(evals, 1)
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 1)

    def test_quantity_and_measurement_envelope(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyUnits", machine="PY-BOX")
        Log.add_sink(captured.append)
        Log.measurement("SupplyVoltage", 3.31, 0.01, "si.voltage", display_unit="V", ClipNumber=9)

        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 1)
        q = captured[0]["properties"]["SupplyVoltage"]
        self.assertEqual(q["version"], 1)
        self.assertEqual(q["kind"], "si.voltage")
        self.assertAlmostEqual(q["siValue"], 3.31)
        self.assertEqual(q["displayUnit"], "V")
        self.assertAlmostEqual(q["standardUncertainty"], 0.01)

    def test_stage_exception_captured(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyErr")
        Log.add_sink(captured.append)
        with self.assertRaises(RuntimeError):
            with Log.stage("FailingStage"):
                raise RuntimeError("boom-py")
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["level"], "Error")
        self.assertIn("boom-py", captured[0]["exception"])

    def test_asyncio_contextvars_isolation(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyAsync")
        Log.add_sink(captured.append)

        async def worker(tag: str) -> None:
            with Log.scope(Worker=tag):
                await asyncio.sleep(0.01)
                Log.info(f"hello-{tag}")

        async def run_both() -> None:
            await asyncio.gather(worker("A"), worker("B"))

        asyncio.run(run_both())
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 2)
        by_msg = {e["message"]: e["properties"]["Worker"] for e in captured}
        self.assertEqual(by_msg["hello-A"], "A")
        self.assertEqual(by_msg["hello-B"], "B")

    def test_udp_delivery(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(2.0)
        port = sock.getsockname()[1]
        try:
            Log.configure(LogConfig(application="PyUdp", udp_endpoint=f"127.0.0.1:{port}"))
            Log.info("udp-py-msg", Language="python")
            self.assertTrue(Log.flush(2.0))
            data, _ = sock.recvfrom(4096)
            obj = json.loads(data.decode("utf-8").strip())
            self.assertEqual(obj["message"], "udp-py-msg")
        finally:
            sock.close()

    def test_file_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "rot.ndjson")
            Log.configure(LogConfig(application="PyRot", file_path=p, max_file_bytes=200))
            for i in range(5):
                Log.info(f"rotation-line-{i}-padding-padding-padding-padding")
            Log.flush(2.0)
            Log.shutdown()
            files = os.listdir(tmp)
            self.assertTrue(any(f.endswith(".bak") for f in files), f"Expected .bak rotation file in {files}")

    def test_file_and_tcp_delivery_and_stdlib_handler(self) -> None:
        srv = _ThreadedTcpServer(("127.0.0.1", 0), _TcpLineCollector)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        with tempfile.TemporaryDirectory() as tmp:
            ndjson_path = os.path.join(tmp, "py.ndjson")
            Log.configure(
                LogConfig(
                    application="PyTcpTest",
                    machine="PY-HOST",
                    run_id="run-tcp-py",
                    file_path=ndjson_path,
                    tcp_endpoint=f"127.0.0.1:{port}",
                )
            )
            py_logger = logging.getLogger("livebarn.py.test")
            py_logger.setLevel(logging.DEBUG)
            handler = LogForgeHandler()
            py_logger.addHandler(handler)
            try:
                py_logger.warning("Python stdlib warning")
                Log.info("Direct static info", Language="python")
                self.assertTrue(Log.flush(3.0))
                # The server may not have accepted the connection yet
                deadline = time.monotonic() + 20
                while len(srv.lines) < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
            finally:
                py_logger.removeHandler(handler)
                Log.shutdown()
                srv.shutdown()
                srv.server_close()

            with open(ndjson_path, "r", encoding="utf-8") as fh:
                file_lines = [json.loads(line) for line in fh if line.strip()]

        self.assertEqual(len(file_lines), 2)
        self.assertEqual(len(srv.lines), 2)
        parsed_tcp = [json.loads(x) for x in srv.lines]
        self.assertEqual(parsed_tcp[0]["level"], "Warn")
        self.assertEqual(parsed_tcp[1]["properties"]["Language"], "python")

    def test_loguru_bind_catch_opt_patch_success_and_complete(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyLoguru", minimum_level="Trace")
        sid = Log.add_sink(captured.append, min_level="Info", filter_fn=lambda r: "dropme" not in r["message"])
        Log.add_patcher(lambda r: r["properties"].update(Patched="yes"))

        bound = Log.bind(Rink=2).bind(ClipNumber=88)
        bound.debug("filtered-by-sink-min-level")
        bound.info("dropme-by-sink-filter")
        bound.success("Ready on rink")

        @Log.catch(ZeroDivisionError, reraise=False, default=-1, diagnose=True)
        def bad_math(secret_num: int) -> int:
            local_val = secret_num + 1
            return local_val // 0

        self.assertEqual(bad_math(41), -1)

        with Log.catch(ValueError, reraise=False):
            raise ValueError("context-caught")

        async def async_caught() -> str:
            @Log.catch(RuntimeError, reraise=False, default="safe")
            async def boom() -> str:
                raise RuntimeError("async-boom")
            return await boom()

        self.assertEqual(asyncio.run(async_caught()), "safe")

        def wrapper_call(msg: str) -> None:
            Log.opt(depth=1, lazy=True, record_caller=True).info(lambda: f"wrapped:{msg}")

        wrapper_call("caller-ok")
        self.assertTrue(asyncio.run(Log.complete(2.0)))

        self.assertTrue(Log.flush())
        # Verify captured events: success, bad_math, context-caught, async-boom, caller-ok
        self.assertEqual(len(captured), 5)
        self.assertEqual(captured[0]["properties"]["LogSubLevel"], "Success")
        self.assertEqual(captured[0]["properties"]["Rink"], 2)
        self.assertEqual(captured[0]["properties"]["Patched"], "yes")
        self.assertIn("42", captured[1]["exception"])  # diagnose captured locals
        self.assertEqual(captured[4]["message"], "wrapped:caller-ok")
        self.assertEqual(captured[4]["properties"]["CallerFunc"], "test_loguru_bind_catch_opt_patch_success_and_complete")
        self.assertTrue(Log.remove_sink_by_id(sid))

    def test_enable_disable_env_filter_and_redaction(self) -> None:
        captured: list[dict] = []
        Log.configure(
            application="PyFilter",
            filter_spec="warn,noisy.module=off,verbose.module=debug",
            redact_enabled=True,
        )
        Log.add_sink(captured.append)

        Log.opt(logger="other.module", record_caller=False).info("default-blocked-by-warn")
        Log.opt(logger="noisy.module.worker", record_caller=False).error("noisy-blocked-by-off")
        Log.opt(logger="verbose.module.sub", record_caller=False).debug("verbose-allowed")
        Log.disable("explicit.lib")
        Log.opt(logger="explicit.lib.sub", record_caller=False).fatal("explicit-disabled")
        Log.enable("explicit.lib")
        Log.opt(logger="explicit.lib.sub", record_caller=False).warn(
            "explicit-reenabled", token="gho_secret_123", Nested={"api_key": "abc", "safe": 7}
        )

        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 2)
        self.assertEqual(captured[0]["message"], "verbose-allowed")
        self.assertEqual(captured[1]["message"], "explicit-reenabled")
        self.assertEqual(captured[1]["properties"]["token"], "[REDACTED]")
        self.assertEqual(captured[1]["properties"]["Nested"]["api_key"], "[REDACTED]")
        self.assertEqual(captured[1]["properties"]["Nested"]["safe"], 7)

    def test_backtrace_every_n_first_n_and_sampling(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyBt", minimum_level="Warn", sampling_initial=2, sampling_thereafter=3)
        Log.enable_backtrace(capacity=4, max_level="Debug", auto_dump_on_error=True)
        Log.add_sink(captured.append)

        for i in range(6):
            Log.debug(f"bt-{i}")  # buffered silently, only last 4 kept (bt-2..bt-5)
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 0)

        Log.error("trigger-dump")  # should emit error + dump bt-2..bt-5
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 5)
        self.assertEqual(captured[0]["message"], "trigger-dump")
        self.assertEqual([e["message"] for e in captured[1:]], ["bt-2", "bt-3", "bt-4", "bt-5"])
        self.assertTrue(all(e["properties"]["Backtrace"] for e in captured[1:]))
        Log.disable_backtrace()

        captured.clear()
        for i in range(10):
            Log.every_n("k1", 4, "Warn", f"every-{i}")
            Log.first_n("k2", 2, "Warn", f"first-{i}")
        self.assertTrue(Log.flush())
        msgs = [e["message"] for e in captured]
        self.assertEqual([m for m in msgs if m.startswith("every-")], ["every-0", "every-4", "every-8"])
        self.assertEqual([m for m in msgs if m.startswith("first-")], ["first-0", "first-1"])

        captured.clear()
        for i in range(8):
            Log.warn("burst-same")
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 4)  # 1, 2, then every 3rd after (5, 8) -> 4 emitted

    def test_file_retention_and_gzip_compression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "ret.ndjson")
            Log.configure(
                LogConfig(
                    application="PyRet",
                    file_path=p,
                    max_file_bytes=120,
                    file_retention=2,
                    file_compression="gz",
                )
            )
            for i in range(10):
                Log.info(f"compress-retain-line-{i}-" + ("X" * 90))
                time.sleep(0.01)
            Log.flush(3.0)
            Log.shutdown()
            gz_files = [f for f in os.listdir(tmp) if f.endswith(".gz")]
            self.assertGreaterEqual(len(gz_files), 1)
            self.assertLessEqual(len(gz_files), 2)

    def test_rotated_files_as_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Log.configure(file_path=os.path.join(tmp, "z.ndjson"), max_file_bytes=20_000, file_retention=2, file_compression="zip")
            for i in range(400):
                Log.info("zipped", I=i, Text="Zoë" * 20)
            Log.shutdown()
            archives = [f for f in os.listdir(tmp) if f.endswith(".zip")]
            self.assertEqual(2, len(archives))
            for name in archives:
                with zipfile.ZipFile(os.path.join(tmp, name)) as archive:
                    self.assertIsNone(archive.testzip())
                    self.assertEqual([name[: -len(".zip")]], archive.namelist())
                    rows = [json.loads(line) for line in archive.read(archive.namelist()[0]).splitlines()]
                self.assertEqual("Zoë" * 20, rows[0]["properties"]["Text"])
                self.assertGreater(len(rows), 10)

    def test_v2_hmac_mask_templates_and_remote_control(self) -> None:
        import http.server
        import json as _json
        import threading

        # Mask redaction
        captured: list[dict] = []
        Log.configure(LogConfig(application="PyV2Mask", redact_enabled=True, redact_mode="mask"))
        Log.add_sink(captured.append)
        Log.info("mask-check", api_key="secret-xyz-9999")
        self.assertTrue(Log.flush())
        masked_api = captured[-1]["properties"]["api_key"]
        self.assertIn("***", masked_api)
        self.assertTrue(masked_api.endswith("9999"))

        # HMAC redaction (deterministic) + message templates
        captured.clear()
        Log.configure(
            LogConfig(
                application="PyV2Hmac",
                minimum_level="Trace",
                redact_enabled=True,
                redact_mode="hmac",
                redact_hmac_key="py-hmac-secret",
            )
        )
        Log.add_sink(captured.append)
        Log.log_template("Info", "Order {OrderId} for {User}", OrderId=55, User="bob", password="pw1")
        Log.log_template("Info", "Order {OrderId} for {User}", OrderId=56, User="alice", password="pw1")
        self.assertTrue(Log.flush())
        self.assertEqual(captured[0]["message"], "Order 55 for bob")
        self.assertEqual(captured[0]["properties"]["MessageTemplate"], "Order {OrderId} for {User}")
        h1 = captured[0]["properties"]["password"]
        h2 = captured[1]["properties"]["password"]
        self.assertTrue(h1.startswith("hmac:"))
        self.assertEqual(h1, h2)

        # Remote level control polling against live stdlib HTTP server
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = _json.dumps({"version": 2, "effectiveFilterSpec": "warn,PyV2Hmac=debug"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        captured.clear()
        Log.set_filter_spec("error")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/api/control/levels"
            Log.enable_remote_level_control(url, interval_sec=0.05)
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                Log.opt(logger="PyV2Hmac", record_caller=False).debug("remote-ok")
                if any(e["message"] == "remote-ok" for e in captured):
                    break
                time.sleep(0.03)
            Log.opt(logger="OtherLogger", record_caller=False).debug("remote-blocked")
            Log.disable_remote_level_control()
            self.assertTrue(any(e["message"] == "remote-ok" for e in captured))
            self.assertFalse(any(e["message"] == "remote-blocked" for e in captured))
        finally:
            srv.shutdown()
            srv.server_close()
            Log.shutdown()

    def test_directed_mutation_boundaries_and_nan_json(self) -> None:
        captured: list[dict] = []
        Log.clear_sinks()
        Log.clear_patchers()
        Log.configure(
            LogConfig(
                application="PyEdge",
                minimum_level="Info",
                sampling_initial=2,
                sampling_thereafter=0,
                redact_enabled=True,
                filter_spec="auth=off,info",
            )
        )
        Log.add_sink(captured.append)
        Log.add_patcher(lambda r: r["properties"].update({"token": "CANARY_PATCH_LEAK"}))

        # Hierarchical module prefix check: "auth" must NOT suppress "author"
        Log.opt(logger="auth", record_caller=False).error("auth-blocked")
        Log.opt(logger="auth.login", record_caller=False).error("auth-login-blocked")
        Log.opt(logger="author", record_caller=False).info("author-allowed")
        self.assertTrue(Log.flush())
        self.assertEqual([e["message"] for e in captured], ["author-allowed"])
        self.assertEqual(captured[0]["properties"]["token"], "[REDACTED]")

        # Exact sampling_initial boundary with sampling_thereafter=0
        captured.clear()
        for _ in range(5):
            Log.info("cap2-same")
        self.assertTrue(Log.flush())
        self.assertEqual(len(captured), 2)

        # NaN / Infinity JSON strictness
        captured.clear()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nan.ndjson")
            Log.configure(file_path=path)
            Log.info("nan-check", BadF=float("nan"), InfF=float("inf"))
            Log.shutdown()
            with open(path, encoding="utf-8") as fh:
                line = fh.read()
        parsed = json.loads(line, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        self.assertIsNone(parsed["properties"]["BadF"])
        self.assertIsNone(parsed["properties"]["InfF"])
        Log.clear_sinks()
        Log.clear_patchers()
        Log.shutdown()

    def test_roll_interval_max_total_bytes_and_offline_spool_drain(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "py_roll.ndjson")
            spool_dir = os.path.join(tmp, "spool")
            # Unreachable TCP endpoint triggers offline spooling
            Log.configure(
                application="PySpool",
                file_path=log_path,
                max_file_bytes=160,
                file_retention=20,
                file_compression="gz",
                roll_interval="hourly",
                max_total_bytes=450,
                spool_dir=spool_dir,
                tcp_endpoint="127.0.0.1:1",
                flush_on_exit=True,
            )
            for i in range(10):
                Log.info(f"spool-rot-{i}-" + ("X" * 120))
            Log.flush(3.0)
            Log.shutdown()

            gz_files = [f for f in os.listdir(tmp) if f.endswith(".gz")]
            self.assertGreaterEqual(len(gz_files), 1)
            total_gz = sum(os.path.getsize(os.path.join(tmp, f)) for f in gz_files)
            self.assertLessEqual(total_gz, 450)
            spool_file = os.path.join(spool_dir, "logforge-spool-tcp.ndjson")
            self.assertTrue(os.path.exists(spool_file))

            # Now start a real TCP listener and verify spool auto-drains
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            received: list[str] = []

            def accept_loop() -> None:
                srv.settimeout(3.0)
                try:
                    conn, _ = srv.accept()
                    with conn:
                        data = b""
                        while True:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        received.extend(ln for ln in data.decode("utf-8").splitlines() if ln.strip())
                except Exception:
                    pass
                finally:
                    srv.close()

            t = threading.Thread(target=accept_loop, daemon=True)
            t.start()
            Log.configure(application="PySpool", spool_dir=spool_dir, tcp_endpoint=f"127.0.0.1:{port}")
            Log.info("trigger-drain")
            Log.flush(3.0)
            Log.shutdown()
            t.join(timeout=3.0)
            self.assertFalse(os.path.exists(spool_file))
            self.assertGreaterEqual(len(received), 2)

    def test_circular_log_budget_and_low_priority_buffered_writer(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "circ.ndjson")
            Log.configure(
                application="PyCirc",
                file_path=log_path,
                circular_max_bytes=4096,
                circular_segments=4,
                queue_capacity=1024,
                file_buffer_bytes=65536,
                flush_interval_ms=200,
                writer_priority="lowest",
            )
            for i in range(60):
                Log.info(f"py-circ-{i:03d}-" + ("C" * 220))
            self.assertTrue(Log.flush(5.0))
            Log.shutdown()

            files = [os.path.join(tmp, f) for f in os.listdir(tmp) if f.startswith("circ.ndjson")]
            self.assertGreaterEqual(len(files), 2)
            self.assertLessEqual(len(files), 4)
            total_bytes = sum(os.path.getsize(f) for f in files)
            self.assertLessEqual(total_bytes, 4096 + 4 * 450)  # Each file may end one record late
            with open(log_path, "r", encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("py-circ-059", content)

    def test_writer_thread_makes_the_text_from_the_values_of_the_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "writer.ndjson")
            Log.clear_sinks()
            Log.configure(file_path=path, max_file_bytes=1 << 30, run_id="first")
            nested = {"list": [1, 2], "password": "abc"}
            cyclic: list = [1]
            cyclic.append(cyclic)
            Log.info("before", Nested=nested, token="abc", Nan=float("nan"), Where=self)
            Log.info("cyclic", Cyclic=cyclic)
            nested["list"].append(3)
            Log.set_run_id("second")
            Log.info("after")
            self.assertTrue(Log.flush(5.0))
            with open(path, "r", encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh]
            self.assertEqual(["before", "cyclic", "after"], [r["message"] for r in rows])
            self.assertEqual({"list": [1, 2], "password": "[REDACTED]"}, rows[0]["properties"]["Nested"])
            self.assertEqual("[REDACTED]", rows[0]["properties"]["token"])
            self.assertIsNone(rows[0]["properties"]["Nan"])
            self.assertEqual(str(self), rows[0]["properties"]["Where"])
            self.assertEqual(["first", "first", "second"], [r["runId"] for r in rows])

            # Shutdown writes everything that waits, in order, also when it takes longer than two seconds.
            for i in range(100_000):
                Log.info("many", I=i)
            Log.shutdown()
            with open(path, "r", encoding="utf-8") as fh:
                numbers = [json.loads(line)["properties"]["I"] for line in list(fh)[3:]]
            self.assertEqual(list(range(100_000)), numbers)

    def test_the_file_is_the_same_with_and_without_a_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            nested = {"list": [1, 2.5, None, True, {"Token": "abc"}], 7: "seven", None: (), "empty": {}}
            cyclic: dict = {}
            cyclic["self"] = cyclic
            values = dict(
                Text="Zoë 😀 \"quoted\"\n", Half="\udc80", Big=2**70, Small=-(2**63), Float=0.1, Tiny=1e-300, Yes=True, Nothing=None,
                Nested=nested, Cyclic=cyclic, Where=self, password="secret-1234", RunId="own-run", Stage="own-stage",
            )
            for mode, hidden in (("erase", "[REDACTED]"), ("mask", "***1234")):
                rows = []
                for name, sink in (("fast", None), ("sink", lambda record: None)):
                    path = os.path.join(tmp, f"{mode}-{name}-ü.ndjson")
                    Log.clear_sinks()
                    Log.configure(file_path=path, machine="M", redact_mode=mode)
                    if sink:
                        Log.add_sink(sink)
                    with Log.scope(Scoped=1, Text="replaced"):
                        Log.artifact("saved", "screenshot", "/tmp/a.png", **values)
                    Log.shutdown()
                    with open(path, encoding="utf-8") as fh:
                        rows.append(json.loads(fh.read()))
                fast, slow = rows
                fast.pop("timestampUtc"), slow.pop("timestampUtc")
                cyclic_parts = fast["properties"].pop("Cyclic"), slow["properties"].pop("Cyclic")
                self.assertTrue(all(part["self"]["self"] for part in cyclic_parts))
                self.assertEqual(fast, slow)
                props = fast["properties"]
                self.assertEqual(hidden, props["password"])
                self.assertEqual("Zoë 😀 \"quoted\"\n", props["Text"])
                self.assertEqual("\\udc80", props["Half"])
                self.assertEqual(str(2**70), props["Big"])
                self.assertEqual(-(2**63), props["Small"])
                self.assertEqual([1, 2.5, None, True], props["Nested"]["list"][:4])
                self.assertNotEqual("abc", props["Nested"]["list"][4]["Token"])
                self.assertEqual("seven", props["Nested"]["7"])
                self.assertEqual("own-run", fast["runId"])
                self.assertEqual("own-stage", fast["stage"])
                self.assertEqual(threading.get_ident(), fast["threadId"])
                self.assertEqual("image/png", fast["artifacts"][0]["mimeType"])

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork")
    def test_a_forked_child_logs_with_its_own_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fork.ndjson")
            Log.clear_sinks()
            Log.configure(file_path=path)
            # Little enough for one buffer, so that the lines of the processes don't mix in the file
            for i in range(100):
                Log.info("parent", I=i)
            children = []
            for _ in range(3):
                pid = os.fork()
                if pid == 0:
                    for i in range(100):
                        Log.info("child", I=i)
                    Log.shutdown()
                    os._exit(0)
                children.append(pid)
            for pid in children:
                self.assertEqual(0, os.waitpid(pid, 0)[1])
            Log.shutdown()
            with open(path, encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh]
            self.assertEqual(list(range(100)), [r["properties"]["I"] for r in rows if r["message"] == "parent"])
            for pid in children:
                self.assertEqual(list(range(100)), [r["properties"]["I"] for r in rows if r["processId"] == pid])

    def test_without_the_library_only_sinks_work(self) -> None:
        code = """
import logforge
seen = []
logforge.Log.configure(application="NoLibrary")
logforge.Log.add_sink(seen.append, thread="caller")
logforge.Log.info("works")
assert seen[0]["message"] == "works"
try:
    logforge.Log.configure(file_path="never.ndjson")
except RuntimeError as error:
    assert "sdks/c/build.py" in str(error), error
else:
    raise SystemExit("no error")
"""
        env = {**os.environ, "LOGFORGE_C_LIBRARY": "missing-library", "PYTHONPATH": os.path.dirname(os.path.abspath(__file__))}
        self.assertEqual(0, subprocess.run([sys.executable, "-c", code], env=env, timeout=60).returncode)

    def test_sinks_run_on_logforges_thread_and_get_the_time_of_the_call(self) -> None:
        held, seen, in_call, threads = threading.Event(), [], [], set()

        def sink(record: dict) -> None:
            held.wait(20)
            threads.add(threading.get_ident())
            seen.append(record)
            if record["message"] == "call 0":
                Log.info("from the sink")

        def broken(_record: dict) -> None:
            raise ValueError("costs nothing else")

        Log.configure(application="PyTimes")
        Log.add_sink(broken)
        Log.add_sink(sink)
        spans, values = [], [1]
        for i in range(3):
            before = datetime.datetime.now(datetime.timezone.utc)
            Log.info(f"call {i}", Values=values)
            spans.append((before, datetime.datetime.now(datetime.timezone.utc)))
            values.append(i)
            time.sleep(0.05)
        self.assertFalse(Log.flush(0.05))
        self.assertEqual([], seen)
        held.set()
        self.assertTrue(Log.flush() and Log.flush())
        self.assertEqual(["call 0", "call 1", "call 2", "from the sink"], [r["message"] for r in seen])
        self.assertEqual([1], seen[0]["properties"]["Values"])
        coarse = datetime.timedelta(milliseconds=16 if sys.platform == "win32" else 0)  # Python's own clock there
        for record, (before, after) in zip(seen, spans):
            at = datetime.datetime.fromisoformat(record["timestampUtc"].replace("Z", "+00:00"))
            self.assertTrue(before - coarse <= at <= after + coarse, (before, at, after))
        self.assertNotIn(threading.get_ident(), threads)

        Log.add_sink(lambda _: in_call.append(threading.get_ident()), thread="caller")
        Log.info("both")
        self.assertEqual([threading.get_ident()], in_call)
        Log.remove_sink(sink)
        self.assertEqual("both", seen[-1]["message"])  # Removing it first gives it what waits
        Log.info("only for the others")
        self.assertTrue(Log.flush())
        self.assertEqual(5, len(seen))

    def test_console_goes_through_sys_stdout(self) -> None:
        class Loud(io.StringIO):
            def write(self, text: str) -> int:
                Log.info("from the output itself")  # Must neither hang nor go round in circles
                return super().write(text)

        for pretty in (False, True):
            out = Loud()
            Log.clear_sinks()
            Log.configure(console_enabled=True, console_pretty=pretty, console_colorize=False)
            with contextlib.redirect_stdout(out):
                for i in range(1000):
                    Log.info(f"line-{i}-ü")
                self.assertTrue(Log.flush(5.0))
                Log.info("last")
                Log.shutdown()
            lines = out.getvalue().splitlines()
            self.assertEqual(1001, len(lines))
            self.assertTrue(all(f"line-{i}-ü" in line for i, line in enumerate(lines[:1000])))

    def test_console_with_an_encoding_that_lacks_characters(self) -> None:
        code = """
import logforge
logforge.Log.configure(console_enabled=True)
for i in range(1000):
    logforge.Log.info(f"line-{i}" + ("-\\U0001f600\\u2192\\u00fc" if i % 250 == 0 else ""))
"""
        env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.abspath(__file__)), "PYTHONIOENCODING": "cp1252"}
        done = subprocess.run([sys.executable, "-c", code], env=env, timeout=60, capture_output=True, check=True)
        self.assertEqual(b"", done.stderr)
        messages = [json.loads(line)["message"] for line in done.stdout.decode("cp1252").splitlines()]
        self.assertEqual([f"line-{i}" + ("-\U0001f600\u2192\u00fc" if i % 250 == 0 else "") for i in range(1000)], messages)

    def test_a_console_that_fails_is_reported_once(self) -> None:
        class Full(io.StringIO):
            def write(self, text: str) -> int:
                raise OSError("disk full")

        errors = io.StringIO()
        Log.configure(console_enabled=True)
        with contextlib.redirect_stdout(Full()), contextlib.redirect_stderr(errors):
            for _ in range(2):
                Log.info("lost on the console")
                self.assertTrue(Log.flush(5.0))
            Log.shutdown()
        self.assertEqual(1, errors.getvalue().count("LogForge: "))
        self.assertIn("disk full", errors.getvalue())

    def test_https_and_its_spool(self) -> None:
        bodies: list[bytes] = []
        answers = [False, True, True]

        def urlopen(request, timeout):
            self.assertEqual("https://logs.example/in", request.full_url)
            if not answers.pop(0):
                raise OSError("no network")
            bodies.append(request.data)
            return contextlib.nullcontext(mock.Mock(status=200))

        with tempfile.TemporaryDirectory() as tmp, mock.patch("urllib.request.urlopen", urlopen):
            Log.configure(http_endpoint="https://logs.example/in", spool_dir=tmp)
            Log.info("one")
            self.assertTrue(Log.flush(5.0))
            Log.info("two")
            Log.shutdown()
            self.assertEqual(["two", "one"], [json.loads(body)["message"] for body in bodies])
            self.assertEqual([], os.listdir(tmp))

    def test_console_and_a_queue_that_waits(self) -> None:
        code = """
import logforge
logforge.Log.configure(console_enabled=True, queue_capacity=64, when_full="wait")
for i in range(5000):
    logforge.Log.info("line", I=i)
"""
        env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.abspath(__file__))}
        out = subprocess.run([sys.executable, "-c", code], env=env, timeout=60, capture_output=True, check=True).stdout
        self.assertEqual(list(range(5000)), [json.loads(line)["properties"]["I"] for line in out.splitlines()])

    def test_shutdown_is_quick_when_the_viewer_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as viewer:
            # With its short queue full, connecting takes long: two seconds on Windows, no end on Linux.
            viewer.bind(("127.0.0.1", 0))
            viewer.listen(1)
            waiting = [socket.socket() for _ in range(4)]
            for client in waiting:
                client.setblocking(False)
                client.connect_ex(viewer.getsockname())
            time.sleep(0.2)
            path = os.path.join(tmp, "app.ndjson")
            Log.clear_sinks()
            Log.configure(file_path=path, tcp_endpoint=f"127.0.0.1:{viewer.getsockname()[1]}", spool_dir=os.path.join(tmp, "spool"))
            for i in range(50):
                Log.info("many", I=i)
            started = time.monotonic()
            Log.shutdown()
            self.assertLess(time.monotonic() - started, 8.0)
            for client in waiting:
                client.close()
            for file in (path, os.path.join(tmp, "spool", "logforge-spool-tcp.ndjson")):
                with open(file, "r", encoding="utf-8") as fh:
                    self.assertEqual(list(range(50)), [json.loads(line)["properties"]["I"] for line in fh])


if __name__ == "__main__":
    unittest.main()
