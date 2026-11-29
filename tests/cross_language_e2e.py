"""
Dual-Backend Cross-Language End-to-End Verification:
Verifies all 4 static logger SDKs (C#, Python, Rust, C++20) streaming live structured
events + artifacts into BOTH:
  1. The .NET 11 LogForge collector (`LogForge.Cli web`)
  2. The Flagship Rust LogForge collector (`logforge-rs web`)
and checks /api/events, /api/groups, /api/metrics, /api/filters, and /api/demo + PNG artifacts.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "sdks", "python"))

from logforge import Log, LogConfig  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_health(url: str, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode("utf-8"))
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"LogForge web server at {url} did not become healthy within {timeout}s")


def post_json(url: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else b""
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=3.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def verify_collector(
    label: str,
    expected_engine: str,
    cmd: list[str],
    env: dict[str, str],
    web_port: int,
    tcp_port: int,
    cli_dll: str,
    rust_demo_bin: str,
    cpp_bin: str,
    scratch_root: str,
) -> None:
    web_url = f"http://127.0.0.1:{web_port}"
    server = subprocess.Popen(
        cmd,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        health = wait_for_health(web_url)
        assert health.get("engine") == expected_engine, f"{label}: unexpected engine {health.get('engine')}"
        print(f"[{label}] Collector healthy at {web_url} (engine={health['engine']}, TCP={health['tcpPort']}, UDP={health['udpPort']})")

        # 1. C# StaticLogger client
        subprocess.run(
            ["dotnet", cli_dll, "demo", "--host", "127.0.0.1", "--tcp-port", str(tcp_port), "--count", "3"],
            cwd=ROOT,
            env=env,
            check=True,
        )

        # 2. Python StaticLogger client
        Log.configure(
            LogConfig(
                application="PythonWorker",
                machine="WIN-PYTHON-01",
                run_id="run-python-e2e",
                tcp_endpoint=f"127.0.0.1:{tcp_port}",
            )
        )
        with Log.correlation():
            with Log.scope(Language="python", PageId="page-py-1", ClipNumber=202):
                with Log.stage("PythonAnalyze", RequestId="req-py-202") as st:
                    time.sleep(0.012)
                    st.attach_artifact("screenshot", os.path.join(scratch_root, "py.png"), "Python Frame")
                Log.playwright_trace("Python trace", os.path.join(scratch_root, "py.zip"), ClipNumber=202)
        Log.flush(3.0)
        Log.shutdown()

        # 3. Rust StaticLogger demo binary
        subprocess.run(
            [rust_demo_bin, "--tcp", f"127.0.0.1:{tcp_port}", "--screenshot", os.path.join(scratch_root, "rs.png")],
            check=True,
        )

        # 4. C++20 StaticLogger binary
        subprocess.run(
            [cpp_bin, "--tcp", f"127.0.0.1:{tcp_port}", "--screenshot", os.path.join(scratch_root, "cpp.png")],
            check=True,
        )

        # Poll /api/events until all 4 languages appear
        deadline = time.monotonic() + 8.0
        seen_langs = set()
        events_data = {}
        while time.monotonic() < deadline:
            with urllib.request.urlopen(f"{web_url}/api/events?limit=200", timeout=2.0) as resp:
                events_data = json.loads(resp.read().decode("utf-8"))
            seen_langs = {
                (ev.get("properties") or {}).get("Language")
                for ev in events_data.get("events", [])
                if (ev.get("properties") or {}).get("Language")
            }
            if {"csharp", "python", "rust", "cpp"}.issubset(seen_langs):
                break
            time.sleep(0.1)

        assert {"csharp", "python", "rust", "cpp"}.issubset(seen_langs), (
            f"{label}: Missing languages. Seen={seen_langs}, totalCount={events_data.get('totalCount')}"
        )

        with urllib.request.urlopen(f"{web_url}/api/groups", timeout=2.0) as resp:
            groups_data = json.loads(resp.read().decode("utf-8"))
        machines = {m["machine"] for m in groups_data.get("machines", [])}
        assert {"WIN-CSHARP-CLIENT", "WIN-PYTHON-01", "WIN-RUST-01", "WIN-CPP-01"}.issubset(machines), (
            f"{label}: Missing machine groups: {machines}"
        )

        with urllib.request.urlopen(f"{web_url}/api/metrics", timeout=2.0) as resp:
            metrics = json.loads(resp.read().decode("utf-8"))
        assert len(metrics.get("histogram", [])) == 24, f"{label}: Expected 24 histogram buckets"

        with urllib.request.urlopen(f"{web_url}/api/filters", timeout=2.0) as resp:
            filters = json.loads(resp.read().decode("utf-8"))
        assert len(filters) >= 4, f"{label}: Expected saved filter presets"

        # Trigger /api/demo and verify a real PNG file is served by /api/artifacts/file
        post_json(f"{web_url}/api/demo")
        with urllib.request.urlopen(f"{web_url}/api/events?q=has:screenshot&limit=50", timeout=2.0) as resp:
            shot_events = json.loads(resp.read().decode("utf-8")).get("events", [])
        valid_shot = next(
            (e for e in shot_events if any(a.get("kind") == "screenshot" and os.path.exists(a.get("path", "")) for a in e.get("artifacts", []))),
            None,
        )
        assert valid_shot is not None, f"{label}: Expected demo event with real PNG screenshot on disk"
        with urllib.request.urlopen(f"{web_url}/api/artifacts/file?seq={valid_shot['sequenceId']}&index=0", timeout=2.0) as resp:
            png_bytes = resp.read()
        assert png_bytes[:4] == b"\x89PNG", f"{label}: Artifact file did not return valid PNG header"

        print(
            f"PASS [{label}]: Verified {events_data['totalCount']} events across {sorted(seen_langs)} "
            f"and machines {sorted(machines)} + /api/metrics + PNG artifact."
        )
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def main() -> int:
    scratch_root = os.environ.get("LOGFORGE_TEST_SCRATCH", os.path.join(tempfile.gettempdir(), "logforge_e2e"))
    os.makedirs(scratch_root, exist_ok=True)

    dotnet_env = os.environ.copy()
    dotnet_env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    dotnet_env["DOTNET_NOLOGO"] = "1"
    dotnet_env.setdefault("USERPROFILE", os.path.join(scratch_root, "dotnet_profile"))
    dotnet_env.setdefault("APPDATA", os.path.join(scratch_root, "dotnet_appdata"))
    dotnet_env.setdefault("LOCALAPPDATA", os.path.join(scratch_root, "dotnet_localappdata"))
    dotnet_env.setdefault("NUGET_PACKAGES", os.path.join(scratch_root, "dotnet_nuget"))

    cli_dll = os.path.join(ROOT, "src", "LogForge.Cli", "bin", "Release", "net11.0", "LogForge.Cli.dll")
    rust_viewer_bin = os.environ.get("LOGFORGE_RUST_VIEWER_BIN")
    rust_demo_bin = os.environ.get("LOGFORGE_RUST_DEMO_BIN")
    cpp_bin = os.environ.get("LOGFORGE_CPP_TEST_BIN")

    for label, p in [("LogForge.Cli.dll", cli_dll), ("LOGFORGE_RUST_VIEWER_BIN", rust_viewer_bin), ("LOGFORGE_RUST_DEMO_BIN", rust_demo_bin), ("LOGFORGE_CPP_TEST_BIN", cpp_bin)]:
        if not p or not os.path.exists(p):
            raise FileNotFoundError(f"Required binary missing ({label}): {p}")

    # 1. Verify .NET 11 Collector
    p1_web, p1_tcp, p1_udp = free_port(), free_port(), free_port()
    verify_collector(
        ".NET 11 Collector",
        ".NET 11",
        ["dotnet", cli_dll, "web", "--port", str(p1_web), "--tcp-port", str(p1_tcp), "--udp-port", str(p1_udp)],
        dotnet_env,
        p1_web,
        p1_tcp,
        cli_dll,
        rust_demo_bin,
        cpp_bin,
        scratch_root,
    )

    # 2. Verify Rust Collector
    p2_web, p2_tcp, p2_udp = free_port(), free_port(), free_port()
    verify_collector(
        "Rust Collector",
        "Rust",
        [rust_viewer_bin, "web", "--port", str(p2_web), "--tcp-port", str(p2_tcp), "--udp-port", str(p2_udp)],
        dotnet_env,
        p2_web,
        p2_tcp,
        cli_dll,
        rust_demo_bin,
        cpp_bin,
        scratch_root,
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
