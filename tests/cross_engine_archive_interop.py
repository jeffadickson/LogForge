"""Cross-engine archive interoperability test for LogForge (.NET 11 <-> Rust <-> C++ <-> Python).

Verifies:
1. .NET 11 /api/export/columnar (.lfcol) -> Rust POST /api/import/archive
2. .NET 11 /api/export/bundle   (.lfpack) -> Rust POST /api/import/archive
3. Rust    /api/export/columnar (.lfcol) -> .NET 11 POST /api/import/archive
4. Rust    /api/export/bundle   (.lfpack) -> .NET 11 POST /api/import/archive
5. C++20 zero-dep RFC 1951/1952 rotated .gz archives decompress cleanly with Python gzip.decompress().
"""

from __future__ import annotations

import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(url: str, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as ex:
            last_err = ex
            time.sleep(0.15)
    raise RuntimeError(f"Server did not become ready at {url}: {last_err}")


def http_post(url: str, data: bytes, content_type: str = "application/octet-stream") -> dict:
    req = urllib.request.Request(url, data=data, headers={"Content-Type": content_type}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as ex:
        body = ex.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} -> HTTP {ex.code}: {body}") from ex


def http_get_bytes(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=10.0) as resp:
        return resp.read()


def http_get_json(url: str) -> dict:
    return json.loads(http_get_bytes(url).decode("utf-8"))


def main() -> int:
    rust_bin = os.environ.get("LOGFORGE_RUST_VIEWER_BIN")
    cpp_bin = os.environ.get("LOGFORGE_CPP_TEST_BIN")
    if not rust_bin or not Path(rust_bin).exists():
        print(f"ERROR: LOGFORGE_RUST_VIEWER_BIN not found: {rust_bin}", file=sys.stderr)
        return 2

    dotnet_dll = ROOT / "src" / "LogForge.Cli" / "bin" / "Release" / "net11.0" / "LogForge.Cli.dll"
    if not dotnet_dll.exists():
        print(f"ERROR: LogForge.Cli.dll not found: {dotnet_dll}", file=sys.stderr)
        return 2

    net_port = free_port()
    net_tcp = free_port()
    net_udp = free_port()
    rs_port = free_port()
    rs_tcp = free_port()
    rs_udp = free_port()

    net_env = os.environ.copy()
    net_env.setdefault("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
    net_env.setdefault("DOTNET_NOLOGO", "1")

    net_proc = subprocess.Popen(
        [
            "dotnet",
            str(dotnet_dll),
            "web",
            "--port",
            str(net_port),
            "--tcp-port",
            str(net_tcp),
            "--udp-port",
            str(net_udp),
        ],
        cwd=str(ROOT),
        env=net_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    rs_proc = subprocess.Popen(
        [
            rust_bin,
            "web",
            "--port",
            str(rs_port),
            "--tcp-port",
            str(rs_tcp),
            "--udp-port",
            str(rs_udp),
        ],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )

    try:
        net_base = f"http://127.0.0.1:{net_port}"
        rs_base = f"http://127.0.0.1:{rs_port}"
        wait_ready(f"{net_base}/api/health")
        wait_ready(f"{rs_base}/api/health")

        # 1. Seed .NET 11 with structured events
        seed_lines = [
            json.dumps({
                "timestampUtc": "2026-12-24T01:00:00.000Z",
                "level": "Info",
                "logger": "Interop.DotNet",
                "machine": "DOTNET-NODE",
                "runId": "run-interop-1",
                "stage": "Encode",
                "elapsedMs": 12.5,
                "message": f"dotnet-interop-event-{i} frame {100 + i}",
            })
            for i in range(5)
        ]
        http_post(f"{net_base}/api/ingest", ("\n".join(seed_lines) + "\n").encode("utf-8"), "application/x-ndjson")

        # Export .lfcol and .lfpack from .NET 11
        net_lfcol = http_get_bytes(f"{net_base}/api/export/columnar")
        assert net_lfcol[:8] == b"LFCOL1\x00\x00", "Bad .NET .lfcol magic"
        assert net_lfcol[8:10] == b"\x1f\x8b", "Expected gzip-compressed .NET .lfcol payload"
        net_lfpack = http_get_bytes(f"{net_base}/api/export/bundle")
        assert net_lfpack[:4] == b"PK\x03\x04", "Bad .NET .lfpack ZIP magic"

        # Import .NET archives into Rust
        imp1 = http_post(f"{rs_base}/api/import/archive?filename=dotnet.lfcol", net_lfcol)
        assert imp1["imported"] == 5, f"Rust failed importing .NET .lfcol: {imp1}"
        rs_events = http_get_json(f"{rs_base}/api/events?limit=50")["events"]
        assert any("dotnet-interop-event-4" in e.get("message", "") for e in rs_events), "Missing .NET .lfcol event in Rust"

        http_post(f"{rs_base}/api/clear", b"")
        imp2 = http_post(f"{rs_base}/api/import/archive?filename=dotnet.lfpack", net_lfpack)
        assert imp2["imported"] == 5, f"Rust failed importing .NET .lfpack: {imp2}"
        rs_events2 = http_get_json(f"{rs_base}/api/events?limit=50")["events"]
        assert any("dotnet-interop-event-0" in e.get("message", "") for e in rs_events2), "Missing .NET .lfpack event in Rust"
        print("[PASS] .NET 11 -> Rust (.lfcol & .lfpack DEFLATE)")

        # 2. Seed Rust and export .lfcol and .lfpack -> .NET 11
        http_post(f"{rs_base}/api/clear", b"")
        http_post(f"{net_base}/api/clear", b"")
        rs_seed = [
            json.dumps({
                "timestampUtc": "2026-12-24T02:00:00.000Z",
                "level": "Warn",
                "logger": "Interop.Rust",
                "machine": "RUST-NODE",
                "runId": "run-interop-2",
                "stage": "Upload",
                "elapsedMs": 44.2,
                "message": f"rust-interop-event-{i} clip {200 + i}",
            })
            for i in range(4)
        ]
        http_post(f"{rs_base}/api/ingest", ("\n".join(rs_seed) + "\n").encode("utf-8"), "application/x-ndjson")

        rs_lfcol = http_get_bytes(f"{rs_base}/api/export/columnar")
        assert rs_lfcol[:8] == b"LFCOL1\x00\x00", "Bad Rust .lfcol magic"
        assert rs_lfcol[8:10] == b"\x1f\x8b", "Expected gzip-compressed Rust .lfcol payload"
        rs_col_json = json.loads(gzip.decompress(rs_lfcol[8:]).decode("utf-8"))
        assert len(rs_col_json.get("sequenceIds", [])) == 4, f"Unexpected Rust .lfcol payload: {rs_col_json}"
        rs_lfpack = http_get_bytes(f"{rs_base}/api/export/bundle")
        assert rs_lfpack[:4] == b"PK\x03\x04", "Bad Rust .lfpack ZIP magic"

        imp3 = http_post(f"{net_base}/api/import/archive?filename=rust.lfcol", rs_lfcol)
        assert imp3["imported"] == 4, f".NET failed importing Rust .lfcol: {imp3}"
        net_events = http_get_json(f"{net_base}/api/events?limit=50")["events"]
        assert any("rust-interop-event-3" in e.get("message", "") for e in net_events), "Missing Rust .lfcol event in .NET"

        http_post(f"{net_base}/api/clear", b"")
        imp4 = http_post(f"{net_base}/api/import/archive?filename=rust.lfpack", rs_lfpack)
        assert imp4["imported"] == 4, f".NET failed importing Rust .lfpack: {imp4}"
        net_events2 = http_get_json(f"{net_base}/api/events?limit=50")["events"]
        assert any("rust-interop-event-0" in e.get("message", "") for e in net_events2), "Missing Rust .lfpack event in .NET"
        print("[PASS] Rust -> .NET 11 (.lfcol & .lfpack DEFLATE)")

        # 3. Validate C++20 zero-dep RFC 1951/1952 rotated .gz archive via Python gzip.decompress()
        if cpp_bin and Path(cpp_bin).exists():
            with tempfile.TemporaryDirectory() as tmp:
                subprocess.run([cpp_bin, "--emit-gz-dir", tmp], check=True)
                gz_files = sorted(Path(tmp).glob("*.gz"))
                assert gz_files, f"Expected C++ rotated .gz files in {tmp}"
                for gz_path in gz_files:
                    raw = gzip.decompress(gz_path.read_bytes()).decode("utf-8")
                    lines = [ln for ln in raw.splitlines() if ln.strip()]
                    assert lines, f"Empty decompressed .gz: {gz_path}"
                    for ln in lines:
                        obj = json.loads(ln)
                        assert "cpp-interop-gz-" in obj.get("message", ""), f"Unexpected payload: {obj}"
                print(f"[PASS] C++20 rotated .gz validated via Python gzip.decompress ({len(gz_files)} files)")
        else:
            print("[SKIP] LOGFORGE_CPP_TEST_BIN not set")

        print("ALL CROSS-ENGINE ARCHIVE INTEROP CHECKS PASSED.")
        return 0
    finally:
        for proc in (net_proc, rs_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
