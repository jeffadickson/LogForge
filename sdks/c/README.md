# LogForge as a library with a C interface

[`include/logforge_c.h`](include/logforge_c.h) puts plain C functions in front of the C++ version (`sdks/cpp`), so that every language that can call C gets the same
logger: the call copies its values into a large buffer and returns, and the library's low-priority thread redacts, makes the JSON and writes files and connections.
The Rust SDK (`sdks/rust/logforge`) is a layer over it.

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
| Static, for this computer | `python sdks/c/build.py --static` (needs a C++20 compiler) | `logforge_c.lib`, `liblogforge_c.a` |

The shared libraries need nothing but the system: Windows 10, glibc 2.28 or macOS 11. The static one leaves the C++ library to the program that takes it.
`lib` isn't in the repository.

## Rust

`cargo build` takes, in this order: the library in the folder `LOGFORGE_LIB_DIR`, the one in `sdks/c/lib`, or it compiles the source with the C++ compiler it finds
(`CXX`, `c++`, `clang++`, `g++`, or Visual Studio's on Windows). Compiled or static, the logger becomes part of the program. A shared library has to be delivered beside it.
A library in `sdks/c/lib` that is older than the source gives a warning.
A crate on crates.io would need copies of `sdks/c` and `sdks/cpp/include` inside `sdks/rust/logforge`; a path or git dependency works as it is.

## Test

Build [`tests/test_c.c`](tests/test_c.c) with any C compiler and link the library: it prints `PASS: the C interface`.
