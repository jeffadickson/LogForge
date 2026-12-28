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
- **When the buffer is full**: at 1,048,576 records (`queue_capacity`, 65,536 before) or 256 MiB (`queue_max_bytes`), `WhenFull::DropOldest` (default, as before, counted in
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
  its slots at once. When full, the newest record is dropped, as before.
- **Python**: `_freeze` copies dicts, lists and tuples, and turns other objects into their `str()`; `_to_text` runs on the writer. `shutdown` waits up to 30 s while the queue shrinks (2 s
  before), and so may a program's exit. If it gives up, the writer keeps its file and sockets and closes them when it is done; closing them under it lost a record. The log's folder
  is only checked when the file is opened: on Windows that check took 0.4 ms, and for every record it made 100,000 records take longer than those 30 s.
- **All three**: queues hold 1,048,576 records (65,536 before), without a limit in bytes, unlike C++. `flush` raises the writer to normal priority on Windows while it waits. C# and Rust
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

## One library for all languages: C interface, and Rust on top of it (December 27, 2026)

Jeff's decision: if Rust can use the C++ version without a penalty, the Rust port goes. It can, so `sdks/rust/logforge` is now a layer over the C++ version. C# and Python keep their
own versions. Whether Go gets a layer isn't decided.

- **`sdks/c`**: `include/logforge_c.h` (32 functions, `lf_`), `src/logforge_c.cpp`, `build.py` and a README with the use from C, the build and the order in which Rust looks for a library.
  Structs that may grow carry `struct_size`, or are filled by an init function. Text is a pointer with a length. No exception leaves the library.
- **`sdks/rust/logforge`**: `build.rs` finds or compiles the library, `src/ffi.rs` holds the declarations, `src/lib.rs` the same public API as before. The level is read through
  `lf_level_address()`, so a call below the level never enters the library. Sinks and patchers run in the caller, as before (`SinkThread::Caller`). A panic in one is caught, and goes on
  after the C++ code has returned. The final flush is registered with `atexit`, because a Windows DLL can't wait for its thread while it is unloaded.
- **C++** got what only Rust had: the HMAC redaction, the HTTP transport, exact shortest numbers, more names for levels, a backtrace buffer with its own level that can be dumped by
  hand, `*text*` as a module pattern. A sink may now run in several calling threads at once, as in Rust; `remove_sink` still waits for them.

Differences for Rust programs:
- Building needs a C++20 compiler, or a library made by `sdks/c/build.py`.
- A full queue drops the oldest record, not the newest. `WhenFull::Wait` and `queue_max_bytes` are new.
- A module rule holds for that module and what is below it, no longer for any name that contains the text; that is `*text*` now. Unknown level names in a filter are ignored instead of
  meaning Info.
- Sampling counts per logger, never drops Fatal, and picks other repeats after the first ones.
- Very large and very small numbers are written as `1e+300` instead of with all digits. The readable console text is C++'s.
- Rotated files are called `<file>.<number>.bak`, without the seconds. `machine` is the computer's name unless set.
- The HTTP transport waits for the answer, up to 5 s, and puts the record into the spool if it isn't a success. Before, the answer wasn't looked at.
- `set_enabled(true)` starts the output again after it was off. Records still waiting at the program's end are written.
- Records from `dump_backtrace` carry the id of the thread that dumps them.

Costs on a cloud machine, 300,000 records with 4 fields, old port and new layer: the call 0.47 to 0.9 and 0.46 to 0.8 microseconds, the complete file 2.3 to 3.0 and 1.8 to 2.5 per record. A shared
library costs the same as a compiled-in one. A call below the level takes 0.42 instead of 0.31 nanoseconds. With a sink in the program, a call takes 1.6 to 2.1 instead of 1.5 microseconds.

Checked:
- Linux: the old port's 13 tests, unchanged, and 4 new ones, with the library compiled in and shared; the C++ tests with thread, address and undefined behavior sanitizers, 15 s of the
  fuzz program; the C test with the last two; the Rust viewer's 27 tests; `tests/cross_language_e2e.py` with the new Rust layer. The JSON of old and new was compared on the same calls.
- Windows on Intel/AMD, under Wine: the 17 Rust tests through the DLL, and the C test. Linux on ARM, emulated: the C test.
- Only built, never run anywhere: Windows on ARM, both Macs.
- The test for a missing viewer hangs with a library built before that correction, so it does catch the old C++ code. `build.rs` now warns when the library in `sdks/c/lib` is older than the source.
- Native Windows, commit 5419bf3: `cargo test` with the library compiled by Visual Studio 2022 through `build.rs`, 17 of 17 in 3 runs; through a DLL (`LOGFORGE_LIB_DIR`), one built with
  Clang 23 and one with `cl /std:c++20 /O2 /EHsc /MT /LD`, 17 of 17 in 3 runs each; the C test, 5 runs with each; the C++ test in a CMake Release build, 5 runs.
- Never run on a real machine: the Windows DLL that `build.py` makes with Zig (another C++ library than the two above), and the libraries for ARM and for Macs.

`tests/mutation_runner.py`: the Rust mutants for redaction, backtrace and sampling are gone, because that code is; C++ has the same ones. The runner hasn't been run.

Next: Jeff reviews; don't merge without Jeff's OK. Run Zig's DLL on real Windows before anyone gets it. The libraries aren't in the repository;
a GitHub release would be the place for them, for Jeff to decide.
