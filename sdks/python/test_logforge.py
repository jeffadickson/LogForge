import asyncio
import json
import logging
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest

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
        self.assertEqual(len(captured), 1)

    def test_quantity_and_measurement_envelope(self) -> None:
        captured: list[dict] = []
        Log.configure(application="PyUnits", machine="PY-BOX")
        Log.add_sink(captured.append)
        Log.measurement("SupplyVoltage", 3.31, 0.01, "si.voltage", display_unit="V", ClipNumber=9)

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


if __name__ == "__main__":
    unittest.main()
