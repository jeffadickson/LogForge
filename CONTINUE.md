# How to carry on

Every commit updates this file: what was done, how it was checked and what comes next.

## C++ SDK: everything but the copying on the writer thread (December 27, 2026)

Jeff's design: the logging call puts what it needs into a very large buffer, and the low-priority writer thread does all the rest. It builds on the writer thread that was
there; there is no second one. All of it is in `sdks/cpp/include/logforge.hpp`.

- **The call** (`Log::emit`) checks level, module filters and sampling, takes the time, copies or moves its arguments and the fields of open scopes into a `PendingRecord`, and
  returns. A record below the level never gets to the writer.
- **The writer** (`Dispatcher::run`, `format`) adds the global properties, redacts, calls the sinks, formats and writes. It takes a chunk of up to 256 records at a time.
- **Settings**: `RecordContext` is a shared copy of config, global properties and sinks. Everything that changes one of these must call `context_changed()`. A record gets
  the settings of the moment it was logged.
- **When the buffer is full**: at 1,048,576 records (`queue_capacity`, 65,536 before) or 1 GiB (`queue_max_bytes`, 256 MiB at first), `WhenFull::DropOldest` (default, as before, counted in
  `dropped_count()`) or `WhenFull::Wait` (nothing is lost). It takes memory only for what waits.
- **Waking**: at 256 records (or half the queue), at once for Error and Fatal, `flush()` and `shutdown()`, else within 10 ms.
- **Priority** (only Windows has it): the writer runs at `writer_priority`, but at normal priority while a call waits for it, in `flush()`, `remove_sink`, `shutdown()` or on a full
  buffer (`Hurry`). On a busy PC one of 16 test runs had failed because `flush()` got nothing done in 3 s. No missed wake-up was found in the code. A new writer could also lower its
  priority after `flush()` had raised it; it now looks first.
- **Sinks** run on the writer: level, filter and function. `Log::flush()` waits for them. `SinkThread::Caller` as the fourth argument of `add_sink` keeps the old behavior for a
  sink that needs the caller's thread; such a sink, a patcher or an enabled backtrace makes the call complete the record itself. After `Log::shutdown()` sinks run in the caller.
  `remove_sink` and `clear_sinks` wait up to 5 s for what was logged before, and the sink isn't called after they return. A sink that throws gets a line on stderr.
- `deferred_async` and its ring of 4,096 records are gone (the setting stays, without effect), and with them issue 1, the empty records.

Costs on a cloud machine, Clang 19 with -O2, 300,000 records with one property to a file, before and after: the call 6.1 and 0.7 microseconds, the complete file 6.1 and 1.2
per record.

Checked: `sdks/cpp/tests/test_logforge.cpp` with asserts on (Clang 19, GCC 13; thread, address and undefined behavior sanitizers), `fuzz_logforge.cpp` for 20 s with each
sanitizer; both compile for Windows and Mac. JSON strings compared with the old code on 200,000 random ones. The tests keep their asserts in a Release build (`#undef NDEBUG`); before December 27, 2026
CMake's Release setting switched them off. `sdks/cpp26`'s test doesn't compile with Clang 19, with or without this change; its new `flush()` calls are untested. The tests of
`.github/workflows/ci.yml`, cross-language ones included, haven't run, because that workflow is switched off.

Native Windows, Clang 23.1.6, on a busy PC: commit ca04e907 passed 15 of 16 runs, see Priority. With the correction (a191e93b), 78 runs at full load:
no flush took over 3 s, the step that had failed took 0.43 s at most, and the Windows-only priority test passed in all 76 runs that reached it. The other 2 runs failed in the test itself:
it closed its listening socket before its server thread had accepted the connection, which a faster `shutdown()` makes more likely. The test now joins that thread first, with a limit of
30 s for the connection. Repeating only that step on Windows, joining first failed in none of 2,000 runs (87 before). Only the test changed after a191e93b.

## C#, Rust and Python: no JSON in the call (December 27, 2026)

The same idea as in C++, kept smaller. The call checks level and sampling, copies its values and returns; the low-priority writer thread that was there joins the properties,
redacts, makes the JSON (and the console text) and writes it. The text is the same as before, byte for byte. Files and network connections still carry JSON lines, by decision.

- **C#**: `PendingRecord` (`Internal/BackgroundDispatcher.cs`) goes through the queue, `Log.Complete` finishes it. `Log.FreezeValue` copies what the caller could change after the
  call: arrays of simple values are cloned, other objects are turned into a `JsonElement` in the call, which is the one place where JSON is still made there. The writer's loop now blocks
  instead of awaiting. Before, the first wait moved the work to the thread pool, so it never ran at the low priority. `Dispose` waits up to 30 s while the queue shrinks (3 s before).
  If it doesn't shrink, the network is given up, not the writing: what waits goes to the file and to the spool. Before, a viewer that took the connection but didn't read made the
  shutdown throw away what waited (460 of 500 records in the new test). Only the writer closes its file and sockets.
- **Rust**: `PendingRecord::complete`, called in the worker or in the caller. The bounded channel became an unbounded one with a counter, because a bounded one takes the memory for all
  its slots at once. When full, the newest record is dropped, as before. (Both changed since, see "The same behavior in all versions".)
- **Python**: `_freeze` copies dicts, lists and tuples, and turns other objects into their `str()`; `_to_text` runs on the writer. `shutdown` waits up to 30 s while the queue shrinks (2 s
  before), and so may a program's exit. If it gives up, the writer keeps its file and sockets and closes them when it is done; closing them under it lost a record. The log's folder
  is only checked when the file is opened: on Windows that check took 0.4 ms, and for every record it made 100,000 records take longer than those 30 s.
- **All three**: queues hold 1,048,576 records (65,536 before), without a limit in bytes, unlike C++ (they have one since). `flush` raises the writer to normal priority on Windows while it waits. C# and Rust
  collect records for 10 ms after a first one, unless an error, a flush or the shutdown comes.
- **Sinks, patchers and the backtrace buffer still run in the caller**, unlike C++. The record is then completed there, still without JSON. Moving them would make sinks
  asynchronous for existing programs; not decided.

Cost of a call and of the complete file per record, in microseconds, before and after, on a cloud machine with 300,000 records: C# 2.4 / 2.4 and 1.0 / 2.9; Rust 15 / 15 and 4 / 5
(0.9 in bursts of 1,000); Python 27 / 33 and 16 / 45. In Python both threads share one interpreter lock, so the file is complete later than before. A million waiting C# records took up to
750 MB.

Checked on Linux: LogForge.Tests, the Rust and Python tests, each with a new test for values and settings that change after the call and for order at shutdown; 20 s of the .NET fuzz run.
The Rust SDK compiles for Windows and Mac. `tests/cross_language_e2e.py` passes: all four languages, the .NET and the
Rust viewer.

The .NET viewer: `LogEventStore.Subscribe` can return the backlog too and joins it with the live events under one lock. The live stream (`/api/stream`) used to read the backlog first and
subscribe afterwards, and an event in between never reached the browser. `WebServer_Api_Otlp_ArtifactSecurity_Sse` failed once on Linux in a way that fits this.

## All four SDKs: a viewer that isn't running (December 27, 2026)

Windows needs about 2 s to report a refused connection, and every record made two attempts. So the file grew by one record every 4 s, and a shutdown took 12 s with 5 records waiting in C#
(4.2 s with one) and as long as it needed in C++ and Rust, which wait without a limit. Now a connection is tried twice only if one was open and broke. After a failed attempt that took 0.1 s or more, records go
straight to the spool for 5 s (`ConnectPause`; `Connector` in Rust); without a spool folder the viewer doesn't get them, as before. A fast refusal, as on Linux, causes no pause. The same holds for the
HTTP output. Connecting has a limit of 3 s in all four; only Python had one.

Each SDK has a test with a listener whose queue is full, which makes connecting slow on Linux too: 50 records, shutdown under 8 s, all in the file and in the spool, in order.
On the old code it fails in C# and Python, and with the old C++ library under Rust it never ends. It wasn't tried on the old Rust port.

## State of the tests

Linux: all tests of the four SDKs (C++ also with thread, address and undefined behavior sanitizers), LogForge.Tests 47 of 47, `tests/cross_language_e2e.py`. The C++ test also passes under Wine.

Native Windows, commit 32d558d on a busy PC, against main in brackets: C# 7 of 9 runs (8 of 9), Rust 9 of 9 (3 of 3), Python 0 of 9 (3 of 3, without the new test) and 8 of 8 with only the folder
check corrected. The C# failures were network tests, once each: V2_ExtendedTransports ("TLS-TCP event missing"), which fails on main too and is still open, and
WebServer_Api_Otlp_ArtifactSecurity_Sse, see the .NET viewer above.

Native Windows, commit f195caf (merged as 1304ab9), much of it at full load: C++ 14 of 14 runs, Rust 11 of 11, Python 11 of 11, C# 13 of 14 ("TLS-TCP event missing" again). A shutdown with a
closed port takes 2.0 to 2.1 s in all four, with 1, 5 and 50 records waiting. The priority calls of Python and C# work there, and no flush failed.

Open: "TLS-TCP event missing" in LogForge.Tests, about once in 10 runs on a busy Windows PC.

## The C interface (December 27, 2026)

**The Rust port stays** (Jeff, December 27, 7:55 PM). Pull request 4 had just replaced it with a layer over the C++ version; the pull request after it brought the port back exactly as it was in
1304ab9. The layer is in commit ef2e74a, `sdks/rust/logforge`, if anyone wants to look at it. There is no release of the libraries, also by Jeff's word.

- **`sdks/c`**: `include/logforge_c.h` (32 functions, `lf_`), `src/logforge_c.cpp`, `build.py` and a README with the use from C and the build. Structs that may grow carry `struct_size`, or are
  filled by an init function. Text is a pointer with a length. No exception leaves the library.
- **C++** got what only Rust had: the HMAC redaction, the HTTP transport, exact shortest numbers, more names for levels, a backtrace buffer with its own level that can be dumped by
  hand, `*text*` as a module pattern. A sink may now run in several calling threads at once, as in Rust; `remove_sink` still waits for them.
- A Windows DLL can't wait for its thread while it is unloaded, so a program has to call `lf_shutdown()` or register it with `atexit`.

Checked:
- Linux: the C++ tests with thread, address and undefined behavior sanitizers, 15 s of the fuzz program; the C test with the last two. Linux on ARM, emulated: the C test.
- Native Windows, commit 5419bf3: the C test with DLLs built with Clang 23 and with `cl /std:c++20 /O2 /EHsc /MT /LD`, 5 runs each; the C++ test in a CMake Release build, 5 runs.
- Never run on a real machine: the Windows DLL that `build.py` makes with Zig (another C++ library than the two above; the C test passes under Wine), and the libraries for ARM and for Macs.
- After the port's return: the 13 Rust tests, the C++ and the C test, and `tests/cross_language_e2e.py`, on Linux. `tests/mutation_runner.py` has the Rust mutants again; it hasn't been run.

## Python on the C library (December 27, 2026)

Jeff: "Well python should call the c library no doubt". `sdks/python/logforge.py` has no writer of its own any more. **A pull request for Jeff to review; don't merge it without Jeff's OK.**

- **In Python, in the calling thread**: levels, filters, sampling, scopes (context variables), sinks, patchers, the backtrace buffer, and redaction if one of the last three is in use. So the
  writer thread doesn't need the interpreter lock. `_Writer` hands the call to `lf_log`, or a finished record to `lf_write_record` when Python had to complete it. `_Library` finds and checks the library.
- **`LF_PACKED`**: `ctypes` needs 1.5 microseconds for each field as a C struct. One block that `struct.pack` makes is three times as fast. The layout is in `logforge_c.h`.
- `lf_log` keeps the interpreter lock (`PyDLL`), because the call is shorter than giving it up; with `when_full="wait"` it gives it up.
- **New in C++ and the C interface**, because Python needs them: list and map values (`ListValue`, `MapValue`) with redaction inside them, the thread's number (`threadId`), microseconds in the time,
  `.zip` for rotated files, `Log::write_record`, `Log::after_fork_in_child`, UTF-8 paths on Windows in the C library, and the console is flushed with each batch. `LF_ABI_VERSION` is 2.
  A C++ program that handles every type of a `Value` with `std::visit` has to handle the two new ones.
- **Two outputs stay in Python**: `sys.stdout`, because Jupyter and `redirect_stdout` replace it, and `https://`, because the library has no TLS. The library's thread calls `_Writer._print` with whole
  batches of lines and `_Writer._post` with each record (`console_output` and `http_output` in `lf_config` and `LogConfig`); queue, text, spool and pauses stay in the library. Only then does
  that thread take the interpreter lock. What these two log themselves is dropped, or it would go round in circles.
  Redirected output on Windows is often cp1252. Characters that `sys.stdout`'s encoding lacks are written as JSON escapes (`\ud83d\ude00`); before, one of them lost its whole batch.
  If writing to `sys.stdout` fails, one line on stderr says so.
- **New in Python**: `queue_max_bytes`, `when_full`, and a forked child that logs. Before, a child's records were lost.

Costs in microseconds per record, Python 3.13 on a cloud machine, middle of 3 runs with 100,000 records, before and after; the complete file takes the same as the calls:
no fields 15.5 and 3.5; 4 fields 18.8 and 7.5; a nested field 21.4 and 12.3; 4 fields with a sink in the program 18.5 and 17.7.
In bursts of 1,000 with 4 fields: the call 14.0 and 7.7, the complete file 17.2 and 8.5. (The 16 and 45 from before were measured another way.)

What changes for Python programs:
- Files, the console and connections need the library. Without it `Log.configure` raises an error; sinks still work. `logforge.py` alone isn't enough any more.
- The readable console text is C++'s.
- In the JSON, `runId`, `stage`, `elapsedMs` and `exception` are left out instead of `null`, properties are sorted by name, letters such as ü aren't escaped, and whole numbers beyond 64 bits are text.
  Keys that a patcher adds beside `properties` reach the sinks but not the file.
- Rotated files are called `<file>.<number>.bak`, without the seconds. Their `.gz` is about 1.8 times as large as Python's (102 and 56 KB for 1 MB), because C++ compresses with a fixed code.
- At the end the program waits until everything is written. Before, it gave up after 30 s or 2 s without progress.
- The HMAC of `True`, `False`, lists and dicts under a secret name is another one than before; it is now the same as C++'s.

Checked: the 26 Python tests with 3.11, 3.12 and 3.13 on Linux, and with the Windows Python 3.13 under Wine through the DLL that Zig makes (fork is skipped there); on emulated Linux ARM 24 of 26, the
other two start a second Python, which the emulator can't. The fuzz program for 8 s. The C++ tests with address, undefined behavior and thread sanitizers, the C test with the first two, and
`tests/cross_language_e2e.py`. Installing with pip, and packages for all six systems. `test_logforge26.cpp` doesn't compile with Clang 19 here, on main neither.
Native Windows with 228d45b: the C++ tests 5 of 5 runs, `build.py --local`, 300,000 records at the end of a program complete in 6 runs, console output in cmd and PowerShell. It found the cp1252
fault above, and that the TCP test closed its server before the lines had arrived (2 of 5 runs on a busy PC). Both are corrected, with two new tests (28 now); not yet run again there.
Never run: any Mac, Windows on ARM, real ARM. Wine needs a small environment (`env -i HOME=... LANG=C.UTF-8 PATH=...`), otherwise it crashes at once.

Next: Jeff reviews this, after a round on native Windows.

## The same behavior in all versions (December 27, 2026)

Jeff: "Let's keep rust then just make sure everyone is in sync". C++ (with Python on top), C# and Rust stay as own versions. **A pull request for Jeff to review; don't merge it without Jeff's OK.**
It builds on the one above, which is merged (pull request 6, 797943b).

**`python tests/same_behavior/run.py`** builds a small driver for each version, runs 24 scripts through all of them and checks what each one wrote. A change in behavior belongs in there first.
`run.py cpp rust` takes only these versions, `--case sampling` only some cases. The commands of the scripts are in the file's head. What a version does differently on purpose is
in the case itself (`not_in`), with the reason.

Brought in line:
- **Rust**: a full queue drops the oldest record (before: the newest); `queue_max_bytes`, `when_full: WhenFull::Wait`; what waits is written when `main` returns (`flush_on_exit`, through C's `atexit`;
  on Windows `std::process::exit` ends the program without it); `set_enabled(true)` starts the output again; an HTTP answer other than 2xx, or none within 5 s, counts as failed and the record goes to
  the spool; microseconds, `threadId`, `.zip` (`file_compression`), an exponent in numbers that would have over 24 characters; `*` in filters; no sampling of Fatal. The queue is now a deque with a lock (`Queue`) instead of a channel.
- **C#**: `QueueMaxBytes`, `WhenFull`; secrets inside lists and objects are hidden (such a value then reaches sinks as a `JsonElement`, others unchanged); `:` and `/` separate modules too; `*text*`;
  no sampling of Fatal. The queue is `Internal/RecordQueue.cs` instead of a channel. In the channel, a full queue could also drop a waiting `Flush`, which then took its whole time limit.
- **C++ and Python**: sampling lets every n-th record after the first ones pass, as zap does (C++ took the 1st, then every n-th); Python: filters and Fatal as in C#. A number or bool in `RunId` or `Stage` counts.
- **Everywhere**: sampling counts per logger, level and text. The queue's limit is 1 GiB, an upper limit: memory is only taken for what waits. With C++'s 256 MiB, a burst of 500,000 small records in Rust lost 12,237 that weren't lost before.

- **C++ on Windows**: at the end of a program, what waited for a connection (TCP, UDP or HTTP) was lost, or held the program up, because `WSACleanup` ran before the exit handler that sends it. It isn't
  called any more. The fault is older than this work; the shared test found it on native Windows.

`LogConfig` in Rust has four new fields, so a program that lists every field without `..Default::default()` has to add them.

These four can change what existing programs log. Jeff said yes to them (December 28, 5:37 AM):
1. A filter in Rust takes a module and what is below it, as in the others, not every name that contains the text. `*auth*` does what `auth` did.
2. Rust has lists and objects as values: `LogValue::List` and `LogValue::Map`, with secrets inside them hidden. A program that matches every kind of `LogValue` has to handle two more.
3. An unknown level name in a C++ filter means Info, as in the others. The rule was ignored.
4. An empty filter text in C++ means no filter. It read `LOGFORGE_FILTER`, which now happens only if no filter is given.

Left as it is: sinks run on the writer thread in C++ and in the calling thread elsewhere; a backtrace with only a size in C++ also keeps records that were logged, and comes before the error.

Different on purpose: the default logger (the source file in C#), property names in C# ignore case, names of rotated files, the readable console text, C# leaves out empty `properties` and `artifacts` and
gives up at the end after 30 s without progress, `https://` only in C# and Python, what happens when a sink throws.

Costs per call, C# 0.6 to 1.2 microseconds before and 0.7 to 1.2 after, Rust 2.7 to 3.8 and 3.1 to 3.6 (4 fields, 500,000 records, cloud machine, first run left out). The complete file takes as long as before.

Checked on Linux: the shared test, the Rust tests (13, and the build with `disable_all`), the C# tests (47), the Python tests (28), the C++ tests with address, undefined behavior and thread sanitizers,
the C test, `tests/cross_language_e2e.py`, 8 threads with small and large queues in Rust and C# (nothing lost when waiting, the count of dropped records exact, order kept), the Python mutants
and NET-06 (the other mutants need Windows). Native Windows (5e0adb2): the shared test 5 of 5 runs, C++ (Release) 5 of 5, Rust 5 of 5, Python 5 of 5, C# 4 of 5 (the "TLS-TCP event missing" that main has too). Programs that end without a shutdown, with
3 and 200,000 records, to a file and over TCP: complete and in order in C++ (return, `exit`) and in Rust (return, panic). Rust with `std::process::exit` loses most of them there, as the README and the book
say. Never run: Macs, ARM.

After the four changes: the shared test (96 runs), the Rust, C++ and C tests on Linux; not yet on native Windows.

The Rust viewer (`rust/logforge-viewer/src/embedded.rs`, `convert_value`) hands on lists and objects too. Without that it didn't compile any more, because its `match` lacked the two new kinds of
`LogValue`; the four changes had been checked without building it. `cargo test --all-targets` in `rust/logforge-viewer` passes (27). Run it after every change of `LogValue`.

Next: Jeff said yes to merging (December 28, 5:58 AM) once this has passed on native Windows, the viewer's build included. Then the small, fast queue follows as a pull request of its own.

## A small, fast queue (December 28, 2026), a pull request

It builds on the pull request above, which passed on native Windows and is merged (pull request 7). Jeff said (December 28, 6:52 AM) to merge this one too once its tests are clean, Windows included.
What the sections above say about 1 GiB, a million records, low priority and sinks in the caller's thread is replaced by this.

Jeff's decisions (December 28): the queue's thread has normal priority; every viewer connection has a thread of its own, so that a slow viewer holds nothing up; the queue is small ("a GB buffer
seems extreme", these logs come "maybe once a second at most", so don't tune for millions of records); its memory is never reallocated; the call converts nothing; the time is accurate; a program's own sinks run on
LogForge's thread in C#, Rust and Python too, as in C++.

- **Queue**: records wait as plain bytes (`Packer`, `Unpacker`) in slabs of 64 KB (`Slab`). A slab is allocated once and goes back for reuse; more are made only when a burst first needs them. A record larger than
  a slab gets one of its own, which is freed. Limit `queue_max_bytes` 4 MB, about 25,000 to 40,000 small records; then the oldest is dropped, or the call waits with `WhenFull::Wait`. C#'s slabs are pinned arrays without
  references, so the garbage collector neither moves nor scans them (`Internal/RecordQueue.cs`); objects and exceptions wait beside them.
- **Viewers**: `Sender` in C++ and Rust, `Internal/NetworkSender.cs` in C#, with their own queue and the same limit.
- **Time**: read right after the level check, from the system's precise clock, stored raw. Python reads it through the C library (`lf_now`), because its own clock is coarse on Windows before 3.13.
- **Sinks**: on LogForge's thread. A program that reads what a sink got must call flush first. `LogSinkThread.Caller` (C#), `add_sink_on(SinkThread::Caller, ...)` (Rust), `thread="caller"` (Python) keep the old way. Removing a
  sink first gives it what waits. Python's sinks get the record as a file does (a date is text, a tuple a list) and need the C library, unless they run in the caller.
- **Still done in the call**: texts that metrics, quantities and stages compose; copies of lists and own classes in C# (they may change afterwards); Python's `str()` and templates; everything if there is a patcher, a
  backtrace, caller information or a sink in the caller's thread.
- C interface: `LF_ABI_VERSION` 3 (`time_ns` in `lf_event`, `lf_now`); `lf_write_record` also reaches the sinks on LogForge's thread. C#'s `Log.Flush` returns whether everything was done in time.
- Waiting for room, `configure` and `shutdown` don't hold the global lock any more: a sink that logs could have blocked forever.

Checked on Linux: the shared test (112 runs, new cases: times, templates, viewers), C++ (plain, address, undefined behavior and thread sanitizers), C, Rust 15, Rust viewer 27, C# 49, Python 29. The libraries for Windows (x86, ARM),
ARM Linux and ARM Mac compile with Zig.

NOT done, in this order:
1. The native Windows round: the shared test, the tests of C++, Rust, C#, Python and the Rust viewer. Then merge.
2. Not run yet with this change: `tests/cross_language_e2e.py` (needs `LOGFORGE_RUST_VIEWER_BIN` and the .NET viewer built); `sdks/python/fuzz_logforge.py`, the C# and Rust fuzzers; speed and
   allocations per call in C# and Python (C++ and Rust were measured: about 0.3 microseconds per call in C++).
3. Texts that still name the old settings: README.md (low priority writers, sinks), `sdks/c/README.md`, `docs/FLAGSHIP_V2_FEATURES.md`, `docs/LOGFORGE_BOOK.md` (5.1). `tests/mutation_runner.py` may name changed lines.
4. Programs that hold a copy of LogForge need the new one after the merge. Not before Jeff says to go on.

## Queue documentation and cross-language test (2026-12-28)

PR 8 is on main at 7a9765f. The README and the book's “Queues and sinks” section now explain the normal-priority writer, 4 MiB per queue,
reused blocks, viewer senders, waiting for space and opting into synchronous callbacks. The C README and feature list agree.
The C# configuration in 4.1 and Rust and C++ examples in 5.1 and 5.3 compiled here with .NET 11.0.100, Rust 1.85.1 and Clang 19.

Linux cross-language test passed on 7a9765f. Both collectors received 11 events from C#, Rust, Python and C++ and passed the metrics and PNG checks.
To repeat from the root, allow localhost sockets and run the following with Python 3 and the above tools on PATH.

```sh
dotnet build src/LogForge.Cli -c Release
cargo build --offline --example demo --manifest-path sdks/rust/logforge/Cargo.toml
cargo build --offline --bin logforge-rs --manifest-path rust/logforge-viewer/Cargo.toml
python3 sdks/c/build.py --local
clang++-19 -std=c++20 -pthread -I sdks/cpp/include sdks/cpp/tests/test_logforge.cpp -o /tmp/test_logforge
export LOGFORGE_CPP_TEST_BIN=/tmp/test_logforge
export LOGFORGE_RUST_DEMO_BIN="$PWD/sdks/rust/logforge/target/debug/examples/demo"
export LOGFORGE_RUST_VIEWER_BIN="$PWD/rust/logforge-viewer/target/debug/logforge-rs"
NO_PROXY=localhost,127.0.0.1 python3 tests/cross_language_e2e.py
```

No new Windows run of LogForge here. The SDK fuzzing and allocation measurements listed above remain separate work.
Jeff must approve this documentation merge.
