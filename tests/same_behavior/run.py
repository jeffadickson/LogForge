#!/usr/bin/env python3
"""Runs the same cases through the C++, C#, Rust and Python versions of LogForge and compares what each one writes.

    python tests/same_behavior/run.py                     all versions
    python tests/same_behavior/run.py cpp rust            only these
    python tests/same_behavior/run.py --case sampling     only cases whose name contains this

Needs a C++20 compiler (CXX names another one), the .NET SDK and Cargo. On Windows, start it in a Visual Studio developer prompt.

A case is a script, one command per line, with tabs between the words. Every version has a small driver that runs it:

    config KEY VALUE                        a setting for the next configure
    configure
    log N LEVEL LOGGER MESSAGE FIELDS...    N times the same call. A field is three words: name, type, value
    count N MESSAGE                         N calls with the field I = 0, 1, 2, ...
    template MESSAGE FIELDS...              a message with the names of fields in braces
    slow_sink                               a sink that takes 0.3 s for each record
    global NAME TYPE VALUE, scope FIELDS..., end_scope, sink, set_enabled, disable, enable, flush, print_dropped
    sleep                                   one second, in which the writer hands on or drops what waits
    wait                                    until the HTTP server of this script holds a request

No script ends with a shutdown: what waits must be written when the program ends.
"""

import argparse
import datetime
import functools
import gzip
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WINDOWS = os.name == "nt"
ALL = ("cpp", "csharp", "rust", "python")


def build(name, out):
    """The command that starts a version's driver."""
    def run(*command, **options):
        done = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **options)
        if done.returncode:
            raise SystemExit(f"{name} can't be built:\n{done.stdout}")

    if name == "cpp":
        exe = out / "driver.exe"
        source, include = HERE / "driver.cpp", ROOT / "sdks" / "cpp" / "include"
        compiler = os.environ.get("CXX") or next(filter(shutil.which, ["cl"] if WINDOWS else ["c++", "g++", "clang++"]), "c++")
        if Path(compiler).stem.lower() in ("cl", "clang-cl"):
            run(compiler, "/nologo", "/std:c++20", "/EHsc", "/utf-8", f"/I{include}", source, f"/Fe{exe}", f"/Fo{out / 'driver.obj'}")
        else:
            run(compiler, "-std=c++20", f"-I{include}", source, "-o", exe, *([] if WINDOWS else ["-pthread"]))
        return [str(exe)]
    if name == "csharp":
        run("dotnet", "build", HERE / "csharp", "-c", "Release", "-o", out / "csharp")
        return ["dotnet", str(out / "csharp" / "SameBehavior.dll")]
    if name == "rust":
        run("cargo", "build", "--manifest-path", HERE / "rust" / "Cargo.toml", "--target-dir", out / "rust")
        return [str(out / "rust" / "debug" / ("same-behavior.exe" if WINDOWS else "same-behavior"))]
    run(sys.executable, ROOT / "sdks" / "c" / "build.py", "--local")
    return [sys.executable, str(HERE / "driver.py")]


class Server:
    """Takes one POST per record. It can hold the first one back and refuse the first few."""

    def __init__(self, refuse=0):
        self.bodies, self.refuse = [], refuse
        self.holds_one, self.go_on = threading.Event(), threading.Event()
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                server.holds_one.set()
                server.go_on.wait(20)
                server.refuse -= 1
                refused = server.refuse >= 0
                if not refused:
                    server.bodies.append(body)
                self.send_response(503 if refused else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self._http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._http.server_port}/api/ingest"
        threading.Thread(target=self._http.serve_forever, daemon=True).start()

    def close(self):
        self._http.shutdown()
        self._http.server_close()


class Viewer:
    """Takes a TCP connection and reads from it, or never does."""

    def __init__(self, reads):
        self.text, self._open = "", []
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.endpoint = f"127.0.0.1:{self._socket.getsockname()[1]}"
        self._thread = threading.Thread(target=self._read if reads else self._only_accept, daemon=True)
        self._thread.start()

    def _read(self):
        connection, _ = self._socket.accept()
        with connection, connection.makefile("rb") as stream:
            self.text = stream.read().decode()

    def _only_accept(self):
        while True:
            try:
                self._open.append(self._socket.accept()[0])
            except OSError:
                return

    def close(self):
        """After the driver has ended, so all that it sent is on its way."""
        if not self._open:
            self._thread.join(20)
        for connection in self._open:
            connection.close()
        self._socket.close()


class Result:
    def __init__(self, folder, output, server, viewer, seconds):
        self.folder, self.output, self.server, self.viewer, self.seconds = folder, output, server, viewer, seconds

    def records(self):
        path = self.folder / "log.ndjson"
        return parse(path.read_text(encoding="utf-8")) if path.exists() else []


def parse(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def run_driver(command, script, refuse=0, hold=None, environment=None, viewer_reads=None):
    """`hold`: the server keeps the first request until the driver has printed this, or for so many seconds after its `wait`."""
    with tempfile.TemporaryDirectory(prefix="logforge-same-") as temp:
        folder = Path(temp)
        server = Server(refuse)
        if hold is None:
            server.go_on.set()
        viewer = None if viewer_reads is None else Viewer(viewer_reads)
        places = {"{folder}": str(folder), "{url}": server.url, "{viewer}": viewer.endpoint if viewer else ""}
        lines = [functools.reduce(lambda line, place: line.replace(*place), places.items(), line) for line in script]
        (folder / "script.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        environment = {**{k: v for k, v in os.environ.items() if k != "LOGFORGE_FILTER"}, **(environment or {})}
        started_at = time.monotonic()
        process = subprocess.Popen([*command, str(folder / "script.txt")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, encoding="utf-8", env=environment)
        limit = threading.Timer(60, process.kill)
        limit.start()
        output = []
        for line in process.stdout:
            output.append(line.strip())
            if line.strip() == "waiting":
                assert server.holds_one.wait(20), "no request came"
                process.stdin.write("\n")
                process.stdin.flush()
                if isinstance(hold, float):
                    threading.Timer(hold, server.go_on.set).start()
            elif hold == line.split(" ")[0].strip():
                server.go_on.set()
        code = process.wait()
        seconds = time.monotonic() - started_at
        limit.cancel()
        server.close()
        if viewer:
            viewer.close()
        assert code == 0, f"the driver ended with {code}: {output}"
        yield Result(folder, output, server, viewer, seconds)


CASES = {}
FILE = ["config\tfile_path\t{folder}/log.ndjson"]
HTTP = ["config\thttp_endpoint\t{url}"]


def case(script, **options):
    def add(check):
        CASES[check.__name__.replace("_", " ")] = (script, options, check)
        return check
    return add


def log(message, *fields, level="Info", logger="", times=1):
    return "\t".join(["log", str(times), level, logger, message, *(str(word) for field in fields for word in field)])


def expect(got, wanted):
    if got != wanted:
        texts = [str(v) if len(str(v)) < 600 else f"{str(v)[:600]}... ({len(v)} items)" for v in (wanted, got)]
        raise AssertionError(f"\n      wanted {texts[0]}\n      got    {texts[1]}")


def messages(records):
    return [r["message"] for r in records]


VALUES = [
    *FILE,
    "config\trun_id\trun-1",
    "configure",
    "global\tRegion\ttext\twest",
    log("text", ("T", "text", 'quote " backslash \\ ü 漢 😀')),
    log("plain", ("I", "int", -9007199254740993), ("N", "number", 0.1), ("B", "bool", "true"), ("Z", "null", "-")),
    log("large and small", ("L", "number", 1e300), ("S", "number", 5e-324)),
    log("quantity", ("P", "quantity", "Pressure|101325|kPa")),
    "scope\tRegion\ttext\teast\tJob\tint\t7",
    log("scope", ("Job", "int", 8)),
    "end_scope",
    log("run and stage", ("RunId", "text", "run-2"), ("Stage", "text", "load")),
    log("run and stage as numbers", ("RunId", "int", 42), ("Stage", "bool", "true")),
    log("secrets", ("Password", "text", "hunter2"), ("token", "int", 12345), ("tokens", "int", 3)),
    log("logger", logger="Net.Http", level="Error"),
]


def check_values(result):
    records = result.records()
    by_message = {r["message"]: r for r in records}
    props = {name: {k: v for k, v in r.get("properties", {}).items() if k != "Region"} for name, r in by_message.items()}
    expect(len(records), 9)
    now = datetime.datetime.now(datetime.timezone.utc)
    for r in records:
        fraction = r["timestampUtc"].split(".")[1].split("+")[0].rstrip("Z")
        assert len(fraction) >= 6, f"time without microseconds: {r['timestampUtc']}"
        age = now - datetime.datetime.fromisoformat(r["timestampUtc"].replace("." + fraction, "." + fraction[:6]).replace("Z", "+00:00"))
        assert datetime.timedelta(seconds=-1) < age < datetime.timedelta(minutes=1), age
        assert isinstance(r["threadId"], int) and isinstance(r["processId"], int), r
        expect((r["application"], r["machine"]), ("app", "machine"))
        expect((r["runId"], r.get("stage")), {"run and stage": ("run-2", "load"), "run and stage as numbers": ("42", "true")}
               .get(r["message"], ("run-1", None)))
        expect(r["properties"]["Region"], "east" if r["message"] == "scope" else "west")
    expect(len({r["threadId"] for r in records}), 1)
    expect(props["text"], {"T": 'quote " backslash \\ ü 漢 😀'})
    expect(props["plain"], {"I": -9007199254740993, "N": 0.1, "B": True, "Z": None})
    expect(props["large and small"], {"L": 1e300, "S": 5e-324})
    text = (result.folder / "log.ndjson").read_text(encoding="utf-8")
    assert "0" * 30 not in text, "a number is written with all its zeros"
    quantity = props["quantity"]["P"]
    expect({k: quantity[k] for k in ("version", "kind", "siValue", "displayUnit")},
           {"version": 1, "kind": "Pressure", "siValue": 101325, "displayUnit": "kPa"})
    expect(props["scope"], {"Job": 8})
    expect(props["secrets"], {"Password": "[REDACTED]", "token": "[REDACTED]", "tokens": 3})
    expect((by_message["logger"]["logger"], by_message["logger"]["level"], by_message["text"]["logger"]), ("Net.Http", "Error", "app"))


@case(VALUES)
def values(result):
    check_values(result)


@case([*FILE, "sink", *VALUES[1:]])
def values_with_a_sink(result):
    check_values(result)


NESTED = [*FILE, "configure", log("nested", ("Request", "nested", "-"))]


@case(NESTED)
def secrets_in_nested_values(result):
    expect(result.records()[0]["properties"]["Request"],
           {"user": "ann", "password": "[REDACTED]", "list": [1, {"Token": "[REDACTED]"}]})


@case(["sink", *NESTED])
def secrets_in_nested_values_with_a_sink(result):
    secrets_in_nested_values(result)


@case([*FILE, "config\tredact_mode\tmask", "configure", log("m", ("secret", "text", "abcdefgh"), ("token", "text", "abc"))])
def masked_secrets(result):
    expect(result.records()[0]["properties"], {"secret": "***efgh", "token": "****"})


@case([*FILE, "config\tredact_mode\thmac", "configure", log("m", ("secret", "text", "abcdefgh"), ("token", "int", 12345))])
def hashed_secrets(result):
    import hashlib
    import hmac
    key = b"logforge-default-redaction-key"
    expect(result.records()[0]["properties"],
           {name: "hmac:" + hmac.new(key, text, hashlib.sha256).hexdigest()[:16] for name, text in (("secret", b"abcdefgh"), ("token", b"12345"))})


# The first three, then every fourth. The counts start again with every second, so a run may see two rounds.
@case([*FILE, "config\tsampling_initial\t3", "config\tsampling_thereafter\t4", "configure",
       "log\t20\tInfo\ta\tsame", "log\t3\tInfo\tb\tsame", "log\t20\tFatal\ta\tsame"], tries=3)
def sampling(result):
    counts = {}
    for r in result.records():
        key = (r["level"], r["logger"])
        counts[key] = counts.get(key, 0) + 1
    expect(counts, {("Info", "a"): 7, ("Info", "b"): 3, ("Fatal", "a"): 20})


# With 4 calls after the first 3, only the last one passes: it is the fourth.
@case([*FILE, "config\tsampling_initial\t3", "config\tsampling_thereafter\t4", "configure", "log\t6\tInfo\ta\tsame"], tries=3)
def sampling_before_the_first_repeat(result):
    expect(len(result.records()), 3)


FILTERED = ["net", "net.http", "net::http", "net/http", "network", "my.net", "other"]


def loggers_with(rule):
    return [*FILE, f"config\tfilter\t{rule}", "configure", *(log("m", logger=name) for name in FILTERED)]


def loggers(result):
    return [r["logger"] for r in result.records()]


@case(loggers_with("Net=error,warn,net.http=info"))
def filter_by_module(result):
    expect(loggers(result), ["net.http"])


@case(loggers_with("net=off"))
def filter_that_turns_a_module_off(result):
    expect(loggers(result), ["network", "my.net", "other"])


@case(loggers_with("warn,Net*=info"))
def filter_by_start(result):
    expect(loggers(result), ["net", "net.http", "net::http", "net/http", "network"])


@case(loggers_with("warn,*NET*=info"))
def filter_by_part(result):
    expect(loggers(result), ["net", "net.http", "net::http", "net/http", "network", "my.net"])


@case([*FILE, "config\tfilter\toff,net=loud", "configure", log("a", level="Debug", logger="net"), log("b", logger="net"), log("c")])
def filter_with_an_unknown_level_means_info(result):
    expect(messages(result.records()), ["b"])


@case([*FILE, "configure", log("a"), log("b", level="Error")], environment={"LOGFORGE_FILTER": "error"})
def filter_from_the_environment(result):
    expect(messages(result.records()), ["b"])


@case([*FILE, "config\tfilter\t", "configure", log("a"), log("b", level="Error")], environment={"LOGFORGE_FILTER": "error"})
def empty_filter_instead_of_the_environment(result):
    expect(messages(result.records()), ["a", "b"])


@case([*FILE, "configure", "disable\tNet", *(log("m", logger=name) for name in FILTERED), "enable\tNet", log("m", logger="net")])
def disabled_module(result):
    expect(loggers(result), ["network", "my.net", "other", "net"])


@case([*FILE, "configure", log("a"), "set_enabled\tfalse", log("b"), "set_enabled\ttrue", log("c")])
def turned_off_and_on(result):
    expect(messages(result.records()), ["a", "c"])


@case([*FILE, "config\tqueue_max_bytes\t100000000", "config\tmax_file_bytes\t100000000", "configure", "count\t50000\tmany"])
def everything_is_written_at_the_end(result):
    expect([r["properties"]["I"] for r in result.records()], list(range(50000)))


def received(result):
    return [r["properties"]["I"] for body in result.server.bodies for r in parse(body)]


# The sink holds LogForge's thread. That must neither delay the calls nor change the times of the records.
@case([*FILE, "configure", "slow_sink", *(log(str(i)) for i in range(5)), "flush"])
def times_are_those_of_the_calls(result):
    records = result.records()
    expect(messages(records), ["0", "1", "2", "3", "4"])
    times = [r["timestampUtc"] for r in records]
    expect(times, sorted(times))
    first, last = (datetime.datetime.fromisoformat(t[:26]) for t in (times[0], times[-1]))
    assert last - first < datetime.timedelta(seconds=0.25), times
    assert result.seconds >= 1.5, result.seconds


@case([*FILE, "configure", "template\tRink {Rink} has {Name}, {Nobody}\tRink\tint\t3\tName\ttext\t{Rink}\ttoken\tint\t5"])
def templates(result):
    record, = result.records()
    expect(record["message"], "Rink 3 has {Rink}, {Nobody}")
    expect(record["properties"],
           {"Rink": 3, "Name": "{Rink}", "token": "[REDACTED]", "MessageTemplate": "Rink {Rink} has {Name}, {Nobody}"})


FULL = [*HTTP, "config\tqueue_capacity\t64", "config\twhen_full\t{}", "configure", "count\t1\tfirst", "wait", "count\t500\tmany", "sleep", "print_dropped"]


# How many records the writer has already taken when it stands still differs, so only the last 64 are certain.
@case([line.format("drop", url="{url}") for line in FULL], hold="dropped")
def full_queue_drops_the_oldest(result):
    got = received(result)
    dropped = int(result.output[-1].split()[1])
    expect(got[0], 0)
    expect(got[-64:], list(range(436, 500)))
    expect(len(got) + dropped, 501)
    expect(got[1:], sorted(got[1:]))


@case([line.format("wait", url="{url}") for line in FULL], hold=0.3)
def full_queue_waits(result):
    expect(received(result), [0, *range(500)])
    expect(result.output[-1], "dropped 0")


@case([*HTTP, "config\tqueue_max_bytes\t100000", "configure", "count\t1\tfirst", "wait", f"count\t100\t{'x' * 10000}", "sleep", "print_dropped"], hold="dropped")
def queue_limit_in_bytes(result):
    got = received(result)
    assert 1 <= len(got) - 1 <= 12, len(got)
    expect(got[-1], 99)
    expect(len(got) + int(result.output[-1].split()[1]), 101)


VIEWER = "config\ttcp_endpoint\t{viewer}"


LARGE_QUEUE = "config\tqueue_max_bytes\t100000000"


@case([VIEWER, LARGE_QUEUE, "configure", "count\t50000\tmany"], viewer_reads=True)
def a_viewer_gets_everything_in_order(result):
    expect([r["properties"]["I"] for r in parse(result.viewer.text)], list(range(50000)))


# Far more than the connection holds. The file must be complete, and the program may wait for the viewer only for some seconds.
@case([*FILE, VIEWER, LARGE_QUEUE, "config\tmax_file_bytes\t100000000", "configure", "count\t50000\tmany"], viewer_reads=False)
def a_viewer_that_stops_reading_holds_nothing_up(result):
    expect([r["properties"]["I"] for r in result.records()], list(range(50000)))
    assert result.seconds < 30, f"the program took {result.seconds:.0f} s"


@case([*HTTP, "config\tspool_dir\t{folder}/spool", "configure", "count\t4\tm"], refuse=2)
def refused_requests_are_kept(result):
    expect(sorted(received(result)), [0, 1, 2, 3])
    assert not (result.folder / "spool" / "logforge-spool-http.ndjson").exists()


def rotated(kind):
    return [*FILE, "config\tmax_file_bytes\t20000", "config\tfile_retention\t100", f"config\tcompress\t{kind}", "configure", "count\t500\tmany"]


def check_rotated(result, suffix, read):
    files = sorted(p for p in result.folder.glob("log.ndjson.*"))
    assert len(files) >= 3 and all(p.suffix == suffix for p in files), files
    got = [r["properties"]["I"] for p in files for r in parse(read(p))] + [r["properties"]["I"] for r in result.records()]
    expect(sorted(got), list(range(500)))


@case(rotated("gz"))
def rotated_files_as_gz(result):
    check_rotated(result, ".gz", lambda p: gzip.decompress(p.read_bytes()).decode())


@case(rotated("zip"))
def rotated_files_as_zip(result):
    def read(path):
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None
            name, = archive.namelist()
            expect(name + ".zip", path.name)
            return archive.read(name).decode()
    check_rotated(result, ".zip", read)


def run_case(version, command, name):
    script, options, check = CASES[name]
    options = dict(options)
    if version in options.pop("not_in", {}):
        return None
    for left in reversed(range(options.pop("tries", 1))):
        try:
            for result in run_driver(command, script, **options):
                check(result)
            return True
        except Exception as problem:  # noqa: BLE001
            if not left:
                return f"{type(problem).__name__}: {problem}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("versions", nargs="*", metavar="version", help=", ".join(ALL))
    parser.add_argument("--case", default="")
    chosen = parser.parse_args()
    versions = chosen.versions or list(ALL)
    if unknown := set(versions) - set(ALL):
        parser.error(f"unknown version: {', '.join(unknown)}")
    names = [name for name in CASES if chosen.case in name]

    failed = 0
    with tempfile.TemporaryDirectory(prefix="logforge-same-build-") as out, ThreadPoolExecutor(4) as pool:
        commands = dict(zip(versions, pool.map(lambda v: build(v, Path(out)), versions)))
        runs = {(v, n): pool.submit(run_case, v, commands[v], n) for n in names for v in versions}
        for name in names:
            results = {v: runs[v, name].result() for v in versions}
            print(f"{name}: " + ", ".join(f"{v} {'ok' if r is True else 'left out' if r is None else 'FAILED'}" for v, r in results.items()))
            for version, result in results.items():
                if result is None:
                    print(f"    {version} {CASES[name][1]['not_in'][version]}")
                elif result is not True:
                    failed += 1
                    print(f"    {version}: {result[:3000]}")
    done = sum(run.result() is not None for run in runs.values())
    print(f"{failed} of {done} runs failed" if failed else f"All {done} runs are as they should be")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
