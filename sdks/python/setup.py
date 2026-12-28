"""Puts LogForge's C library for one system into the package. The rest is in pyproject.toml.

    pip install ./sdks/python                                   for this computer
    LOGFORGE_TARGET=windows-x86_64 pip wheel ./sdks/python      for another one, after `python sdks/c/build.py`

The library comes from sdks/c/lib. For this computer it is compiled if it isn't there, which needs a C++20 compiler.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

try:
    from setuptools.command.bdist_wheel import bdist_wheel
except ImportError:  # setuptools before 70.1
    from wheel.bdist_wheel import bdist_wheel

C_SDK = Path(__file__).resolve().parent.parent / "c"
sys.path.insert(0, str(C_SDK))
from build import TARGETS, host_name  # noqa: E402

# The oldest systems that the libraries of build.py run on
WHEEL_TAGS = {
    "windows-x86_64": "win_amd64",
    "windows-aarch64": "win_arm64",
    "linux-x86_64": "manylinux_2_28_x86_64",
    "linux-aarch64": "manylinux_2_28_aarch64",
    "macos-x86_64": "macosx_11_0_x86_64",
    "macos-aarch64": "macosx_11_0_arm64",
}
TARGET = os.environ.get("LOGFORGE_TARGET") or host_name()


def library() -> Path:
    file = TARGETS[TARGET][1] if TARGET in TARGETS else "liblogforge_c.so"
    path = C_SDK / "lib" / TARGET / file
    if not path.exists():
        if TARGET != host_name():
            sys.exit(f"{path} is missing. Build it with: python sdks/c/build.py {TARGET}")
        subprocess.run([sys.executable, str(C_SDK / "build.py"), "--local"], check=True)
    return path


class BuildWithLibrary(build_py):
    def run(self):
        super().run()
        if not self.editable_mode:  # Then logforge.py finds the library in sdks/c/lib
            folder = Path(self.build_lib) / "logforge_native"
            shutil.rmtree(folder, ignore_errors=True)  # Another system's library, from the last build
            folder.mkdir(parents=True)
            shutil.copy2(library(), folder)


class WheelForOneSystem(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        # A library that was compiled here may need this very system, so it gets the plain tag.
        made_here = TARGET not in WHEEL_TAGS or (TARGET == host_name() and "LOGFORGE_TARGET" not in os.environ)
        return "py3", "none", super().get_tag()[2] if made_here else WHEEL_TAGS[TARGET]


setup(cmdclass={"build_py": BuildWithLibrary, "bdist_wheel": WheelForOneSystem})
