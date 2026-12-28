# LogForge as a library with a C interface

[`include/logforge_c.h`](include/logforge_c.h) puts plain C functions in front of the C++ version (`sdks/cpp`), so that every language that can call C gets the same
logger. The normal-priority writer drains reusable 64 KiB blocks, redacts values and writes JSON. Each viewer connection has its own sender.
ABI 3 adds `time_ns` to `lf_event` and `lf_now` to read the clock. Rebuild bindings and the library together.

```c
#include "logforge_c.h"

lf_config config;
lf_config_init(&config);
config.file_path = (lf_string){"app.ndjson", 10};
lf_configure(&config);

lf_field port = {.key = {"Port", 4}, .type = LF_INT, .value.i = 8080};
lf_event event = {.level = LF_INFO, .message = {"Listening", 9}, .fields = &port, .field_count = 1};
if (*lf_level_address() <= LF_INFO) lf_log(&event);

lf_shutdown();
```

## Building it

| | Command | Result in `sdks/c/lib/<system>-<processor>` |
|---|---|---|
| Shared, for all six systems, from any of them | `python sdks/c/build.py` (needs [Zig](https://ziglang.org): `pip install ziglang`) | `logforge_c.dll`, `liblogforge_c.so`, `liblogforge_c.dylib`, about 800 KB each |
| Shared, for this computer | `python sdks/c/build.py --local` (needs a C++20 compiler) | the same names |
| Static, for this computer | `python sdks/c/build.py --static` (needs a C++20 compiler) | `logforge_c.lib`, `liblogforge_c.a` |

The shared libraries need nothing but the system: Windows 10, glibc 2.28 or macOS 11. The static one leaves the C++ library to the program that takes it.
`lib` isn't in the repository.

## Python

`sdks/python` calls the library with `ctypes`. `sdks/python/setup.py` puts it into the package; `LOGFORGE_TARGET=windows-x86_64 pip wheel ./sdks/python` makes the package for another system.
`logforge.py` looks at `LOGFORGE_C_LIBRARY`, then beside itself in `logforge_native`, then in `sdks/c/lib`, and refuses a library with another `LF_ABI_VERSION`.

For languages where making many C structs is slow there is `LF_PACKED`: all fields of a call in one block of memory. A language that keeps its own levels, sinks and patchers hands finished
records to `lf_write_record`. After a `fork()`, the child calls `lf_after_fork` first.

## Test

Build [`tests/test_c.c`](tests/test_c.c) with any C compiler and link the library: it prints `PASS: the C interface`.
