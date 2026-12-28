#!/usr/bin/env python3
"""Builds the ready-made LogForge libraries (logforge_c) into sdks/c/lib/<system>-<processor>.

    python sdks/c/build.py                       the shared libraries for all six systems, from any of them
    python sdks/c/build.py linux-x86_64 ...      only these
    python sdks/c/build.py --local               the shared library for this computer, with its own compiler
    python sdks/c/build.py --static              the static library for this computer, with its own compiler

Those for other systems need the Zig compiler: `zig` on the PATH, or `pip install ziglang`. They hold their own C++ library
and need nothing but the system itself.
The static library leaves the C++ library to the program. On Windows, start this
and --local in a Visual Studio developer prompt.
"""

import argparse
import importlib.util
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "src" / "logforge_c.cpp"
INCLUDES = [HERE / "include", HERE.parent / "cpp" / "include"]

# Name: Zig's target with the oldest system that is supported, and the file
TARGETS = {
    "windows-x86_64": ("x86_64-windows-gnu", "logforge_c.dll"),
    "windows-aarch64": ("aarch64-windows-gnu", "logforge_c.dll"),
    "linux-x86_64": ("x86_64-linux-gnu.2.28", "liblogforge_c.so"),
    "linux-aarch64": ("aarch64-linux-gnu.2.28", "liblogforge_c.so"),
    "macos-x86_64": ("x86_64-macos.11.0", "liblogforge_c.dylib"),
    "macos-aarch64": ("aarch64-macos.11.0", "liblogforge_c.dylib"),
}


def zig():
    if shutil.which("zig"):
        return ["zig"]
    if importlib.util.find_spec("ziglang"):
        return [sys.executable, "-m", "ziglang"]
    sys.exit("The Zig compiler is missing: put zig on the PATH or run `pip install ziglang`.")


def run(command, **options):
    print("  " + " ".join(map(str, command)), flush=True)
    subprocess.run(list(map(str, command)), check=True, **options)


def include_options(prefix):
    return [f"{prefix}{folder}" for folder in INCLUDES]


def build_shared(name, out):
    target, file = TARGETS[name]
    folder = out / name
    folder.mkdir(parents=True, exist_ok=True)
    options = ["-std=c++20", "-O2", "-DNDEBUG", "-fvisibility=hidden", "-DLOGFORGE_C_BUILD_SHARED", "-shared", "-s"]
    if name.startswith("windows"):
        options += ["-lws2_32", f"-Wl,--out-implib,{folder / 'logforge_c.import.lib'}"]
    elif name.startswith("macos"):
        options += ["-fPIC", "-Wl,-install_name,@rpath/" + file]
    else:
        options += ["-fPIC", "-Wl,-soname," + file, f"-Wl,--version-script={HERE / 'exports.map'}"]
    run([*zig(), "c++", "-target", target, *options, *include_options("-I"), SOURCE, "-o", folder / file])
    for extra in folder.glob("*.pdb"):
        extra.unlink()
    return folder / file


def host_name():
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    return f"{system}-{ {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(machine, machine) }".replace(" ", "")


def build_local(out):
    folder = out / host_name()
    folder.mkdir(parents=True, exist_ok=True)
    if platform.system() == "Windows":
        library = folder / "logforge_c.dll"
        with tempfile.TemporaryDirectory() as work:
            run(["cl", "/nologo", "/std:c++20", "/O2", "/EHsc", "/MT", "/LD", "/utf-8", "/DNOMINMAX", "/DNDEBUG", "/DLOGFORGE_C_BUILD_SHARED",
                 *include_options("/I"), SOURCE, f"/Fe:{library}"], cwd=work)
        return library
    library = folder / ("liblogforge_c.dylib" if sys.platform == "darwin" else "liblogforge_c.so")
    run([*os.environ.get("CXX", "c++").split(), "-std=c++20", "-O2", "-DNDEBUG", "-fPIC", "-fvisibility=hidden", "-pthread", "-shared",
         *include_options("-I"), SOURCE, "-o", library])
    return library


def build_static(out):
    folder = out / host_name()
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        if platform.system() == "Windows":
            library = folder / "logforge_c.lib"
            run(["cl", "/nologo", "/std:c++20", "/O2", "/EHsc", "/MD", "/utf-8", "/DNOMINMAX", "/c", *include_options("/I"), SOURCE,
                 "/Fologforge_c.obj"], cwd=work)
            run(["lib", "/nologo", f"/OUT:{library}", "logforge_c.obj"], cwd=work)
        else:
            library = folder / "liblogforge_c.a"
            library.unlink(missing_ok=True)
            run([*os.environ.get("CXX", "c++").split(), "-std=c++20", "-O2", "-fPIC", "-fvisibility=hidden", "-c",
                 *include_options("-I"), SOURCE, "-o", "logforge_c.o"], cwd=work)
            run([os.environ.get("AR", "ar"), "crs", library, "logforge_c.o"], cwd=work)
    return library


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("targets", nargs="*", metavar="target", help=", ".join(TARGETS))
    parser.add_argument("--local", action="store_true", help="build the shared library for this computer with its own compiler")
    parser.add_argument("--static", action="store_true", help="build the static library for this computer instead")
    parser.add_argument("--out", type=Path, default=HERE / "lib", help="default: sdks/c/lib")
    options = parser.parse_args()
    unknown = [name for name in options.targets if name not in TARGETS]
    if unknown:
        parser.error(f"unknown target {', '.join(unknown)}; there are {', '.join(TARGETS)}")
    out = options.out.resolve()

    if options.static:
        built = [build_static(out)]
    elif options.local:
        built = [build_local(out)]
    else:
        built = [build_shared(name, out) for name in options.targets or TARGETS]
    for file in built:
        print(f"{file}  {file.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
