//! Finds or builds LogForge's C++ library (sdks/c), which this crate calls. In this order:
//!
//! 1. The folder in the environment variable LOGFORGE_LIB_DIR.
//! 2. sdks/c/lib/<system>-<processor>, where sdks/c/build.py puts the libraries it builds.
//! 3. A C++20 compiler: CXX if set, else c++, clang++ or g++, on Windows (MSVC) the one of Visual Studio.
//!    The result is linked into the program.
//!
//! A folder may hold the static library (logforge_c.lib, liblogforge_c.a) or the shared one (logforge_c.dll,
//! liblogforge_c.so, liblogforge_c.dylib). With both, the static one is taken. A shared one has to be delivered with
//! the program; `cargo run` and `cargo test` find it by themselves. One that is older than the source gives a warning.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(logforge_raw_dylib)");
    println!("cargo:rerun-if-changed=build.rs");
    for name in ["LOGFORGE_LIB_DIR", "CXX", "AR"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = env::var("TARGET").unwrap();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let sdks = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let system = if target.contains("windows") {
        "windows"
    } else if target.contains("apple-darwin") {
        "macos"
    } else if target.contains("linux-gnu") {
        "linux"
    } else {
        "other"
    };
    let ready = sdks.join("c/lib").join(format!("{system}-{}", env::var("CARGO_CFG_TARGET_ARCH").unwrap()));
    println!("cargo:rerun-if-changed={}", ready.display());

    if let Some(dir) = env::var_os("LOGFORGE_LIB_DIR").map(PathBuf::from) {
        assert!(link_ready(&dir, &target, &out), "LOGFORGE_LIB_DIR: no logforge_c library in {}", dir.display());
    } else if link_ready(&ready, &target, &out) {
        warn_if_outdated(&ready, &sdks);
    } else {
        compile(&sdks, &target, &out);
    }
}

fn is_msvc(target: &str) -> bool {
    target.ends_with("msvc")
}

fn link_ready(dir: &Path, target: &str, out: &Path) -> bool {
    let static_name = if is_msvc(target) { "logforge_c.lib" } else { "liblogforge_c.a" };
    let shared_name = if target.contains("windows") {
        "logforge_c.dll"
    } else if target.contains("apple") {
        "liblogforge_c.dylib"
    } else {
        "liblogforge_c.so"
    };
    // Copied, because cargo adds only folders under target to the places where a started program looks.
    let copy = |name: &str| {
        let from = dir.join(name);
        if !from.is_file() {
            return false;
        }
        println!("cargo:rerun-if-changed={}", from.display());
        fs::copy(&from, out.join(name)).unwrap_or_else(|e| panic!("copy {}: {e}", from.display()));
        println!("cargo:rustc-link-search=native={}", out.display());
        true
    };
    if copy(static_name) {
        link_static(target);
        true
    } else if copy(shared_name) {
        if target.contains("windows") {
            println!("cargo:rustc-cfg=logforge_raw_dylib");
        } else {
            println!("cargo:rustc-link-lib=dylib=logforge_c");
        }
        true
    } else {
        false
    }
}

fn warn_if_outdated(ready: &Path, sdks: &Path) {
    let changed = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).ok();
    let built = fs::read_dir(ready).into_iter().flatten().flatten().filter_map(|f| changed(&f.path())).min();
    for source in ["c/src/logforge_c.cpp", "c/include/logforge_c.h", "cpp/include/logforge.hpp"] {
        let source = sdks.join(source);
        println!("cargo:rerun-if-changed={}", source.display());
        if changed(&source) > built {
            println!("cargo:warning=The library in {} is older than {}. `python sdks/c/build.py` makes a new one.", ready.display(), source.display());
        }
    }
}

fn link_static(target: &str) {
    println!("cargo:rustc-link-lib=static=logforge_c");
    if target.contains("windows") {
        println!("cargo:rustc-link-lib=ws2_32");
    }
    if target.contains("apple") {
        println!("cargo:rustc-link-lib=c++");
    } else if !is_msvc(target) {
        println!("cargo:rustc-link-lib=stdc++");
    }
}

fn compile(sdks: &Path, target: &str, out: &Path) {
    let source = sdks.join("c/src/logforge_c.cpp");
    let includes = [sdks.join("c/include"), sdks.join("cpp/include")];
    println!("cargo:rerun-if-changed={}", source.display());
    for dir in &includes {
        println!("cargo:rerun-if-changed={}", dir.display());
    }
    if is_msvc(target) {
        compile_msvc(&source, &includes, target, out);
    } else {
        compile_unix(&source, &includes, target, out);
    }
    println!("cargo:rustc-link-search=native={}", out.display());
    link_static(target);
}

const HELP: &str = "The logforge crate needs a C++20 compiler (set CXX to choose one) or a ready-made library: \
                    build it with sdks/c/build.py or name its folder in LOGFORGE_LIB_DIR.";

fn compile_unix(source: &Path, includes: &[PathBuf], target: &str, out: &Path) {
    let chosen = env::var("CXX").ok();
    let host = env::var("HOST").unwrap();
    let candidates: Vec<String> = match &chosen {
        Some(cxx) => vec![cxx.clone()],
        None if target.contains("windows-gnu") && host != target => vec!["x86_64-w64-mingw32-g++".into()],
        None if host != target => vec![format!("{}-g++", target.replace("-unknown", ""))],
        None => ["c++", "clang++", "g++"].map(String::from).to_vec(),
    };
    let object = out.join("logforge_c.o");
    let mut errors = String::new();
    let compiled = candidates.iter().any(|cxx| {
        // CXX may hold arguments, as in "ccache g++".
        let mut words = cxx.split_whitespace();
        let mut command = Command::new(words.next().unwrap_or("c++"));
        command.args(words).args(["-std=c++20", "-O2", "-fPIC", "-fvisibility=hidden", "-c"]);
        for dir in includes {
            command.arg("-I").arg(dir);
        }
        command.arg(source).arg("-o").arg(&object);
        match command.output() {
            Ok(done) if done.status.success() => true,
            Ok(done) => {
                errors += &format!("\n{cxx}: {}", String::from_utf8_lossy(&done.stderr));
                false
            }
            Err(e) => {
                errors += &format!("\n{cxx}: {e}");
                false
            }
        }
    });
    assert!(compiled, "{HELP}{errors}");

    let library = out.join("liblogforge_c.a");
    let _ = fs::remove_file(&library);
    let archiver = env::var("AR").unwrap_or_else(|_| "ar".into());
    let done = Command::new(&archiver).arg("crs").arg(&library).arg(&object).status();
    assert!(matches!(&done, Ok(s) if s.success()), "{archiver} (set AR to choose another one): {done:?}");
}

fn compile_msvc(source: &Path, includes: &[PathBuf], target: &str, out: &Path) {
    let arch = if target.starts_with("aarch64") { "arm64" } else { "x64" };
    let host = if env::var("HOST").unwrap().starts_with("aarch64") { "arm64" } else { "x64" };
    let setup = if arch == host { arch.to_string() } else { format!("{host}_{arch}") };
    let mut script = String::from("@echo off\r\n");
    // Inside a developer prompt for this processor cl.exe is there already.
    if env::var("VSCMD_ARG_TGT_ARCH").ok().as_deref() != Some(arch) {
        let program_files = env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        let vswhere = Path::new(&program_files).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
        let found = Command::new(&vswhere)
            .args(["-latest", "-prerelease", "-products", "*", "-find", r"VC\Auxiliary\Build\vcvarsall.bat", "-utf8"])
            .output()
            .unwrap_or_else(|e| panic!("{HELP}\n{}: {e}", vswhere.display()));
        let found = String::from_utf8_lossy(&found.stdout);
        let vcvars = found.lines().next().unwrap_or_else(|| panic!("{HELP}\nVisual Studio's C++ tools aren't installed."));
        script += &format!("call \"{vcvars}\" {setup} >nul || exit /b 1\r\n");
    }
    script += "cl /nologo /std:c++20 /O2 /EHsc /MD /utf-8 /DNOMINMAX /c";
    for dir in includes {
        script += &format!(" /I\"{}\"", dir.display());
    }
    script += &format!(" \"{}\" /Fo\"logforge_c.obj\" || exit /b 1\r\n", source.display());
    script += "lib /nologo /OUT:logforge_c.lib logforge_c.obj || exit /b 1\r\n";
    let file = out.join("build_logforge_c.cmd");
    fs::write(&file, script).unwrap();
    let done = Command::new("cmd").arg("/c").arg(&file).current_dir(out).output().expect("cmd");
    assert!(
        done.status.success(),
        "{HELP}\n{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
}
