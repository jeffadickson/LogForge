# How to carry on

Every commit updates this file: what was done, how it was checked and what comes next.

## C++ SDK: faster records (December 27, 2026)

`sdks/cpp/include/logforge.hpp` takes 1.95 microseconds for a record that goes to a file, instead of 6.4 (Clang 19 with -O2, 300,000 records with one property, on a cloud
machine). What changed:
- **Settings are shared, not copied.** `Log::emit` works with `GlobalState::current_config()`, one copy for all records until a setting changes. Every function that changes
  `GlobalState::config` must call `config_changed()` right after, or records keep the old settings. The batch test finds that for `set_run_id`.
- **The writer takes everything that waits at once** (`batch_`), and is woken for 256 records, or half of the queue if that is less. Fewer than that wait 10 ms at most.
  `Error` and `Fatal` wake it at once, and so do `flush()` and `shutdown()`. After each batch with nothing behind it the file is flushed, as before.
- **The log's folder is made when the file is opened**, not for every record.

What waits when a program is killed can now be up to 10 ms older than before. Up to `queue_capacity` records can wait while as many again are being written.

Checked: `sdks/cpp/tests/test_logforge.cpp` with asserts on, with Clang 19 and GCC 13, and with the thread, address and undefined behavior sanitizers; `fuzz_logforge.cpp` for
20 seconds with the last two; it compiles for Windows. A Release build of the test defines NDEBUG, which turns its asserts off, so build it without. `sdks/cpp26`'s test
doesn't compile with Clang 19, with or without this change.

## Known fault, not fixed here

With `deferred_async`, a record that finds the ring of 4,096 full is written without its text, time and properties: `try_push(T item)` has already taken the record when it
answers "full", and `enqueue_deferred` then serializes what is left. A fix: take `T&&` and move only on success. The records that go to the queue instead can also
be overtaken by later ones in the ring, because the writer empties the ring first.
