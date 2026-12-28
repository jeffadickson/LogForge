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
sanitizer; both compile for Windows and Mac. JSON strings compared with the old code on 200,000 random ones. A Release build of the test defines NDEBUG, which turns its asserts
off, so build it without. `sdks/cpp26`'s test doesn't compile with Clang 19, with or without this change; its new `flush()` calls are untested. The tests of
`.github/workflows/ci.yml`, cross-language ones included, haven't run, because that workflow is switched off.

Native Windows, Clang 23.1.6, on a busy PC: commit ca04e907 passed 15 of 16 runs, see Priority. With the correction (a191e93b), 78 runs at full load:
no flush took over 3 s, the step that had failed took 0.43 s at most, and the Windows-only priority test passed in all 76 runs that reached it. The other 2 runs failed in the test itself:
it closed its listening socket before its server thread had accepted the connection, which a faster `shutdown()` makes more likely. The test now joins that thread first, with a limit of
30 s for the connection. Repeating only that step on Windows, joining first failed in none of 2,000 runs (87 before). Only the test changed after a191e93b.

Next, not started: the C# SDK still makes the JSON text in the call (`Log.cs`, `SerializeToNdjsonLine` before `dispatcher.Enqueue`).
