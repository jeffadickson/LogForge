"""
Zero-dependency multi-language directed mutation testing runner for LogForge.
Tests directed mutations across Python, C++20, Rust, and .NET 11, always
restoring original source bytes in try/finally blocks.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import subprocess
import sys
import time
from typing import Callable, Optional

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRATCH = os.environ.get(
    "LOGFORGE_MUTATION_SCRATCH",
    r"C:\Users\jeffd\.gemini\antigravity\brain\b7fe702d-20fc-4fce-bb43-1a2f5f8aec8d\scratch",
)
VCVARS64 = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"


@dataclasses.dataclass(frozen=True)
class Mutant:
    id: str
    lang: str
    file: str
    description: str
    find: str
    replace: str
    suite: str


MUTANTS: list[Mutant] = [
    # --- Python SDK (sdks/python/logforge.py) ---
    Mutant(
        "PY-01", "python", "sdks/python/logforge.py",
        "Skip PII/secret redaction pipeline in Log._emit",
        "if cfg.redact_enabled and cfg.redact_keys:",
        "if False and cfg.redact_enabled and cfg.redact_keys:",
        "python",
    ),
    Mutant(
        "PY-02", "python", "sdks/python/logforge.py",
        "Bypass backtrace ring auto-dump on Error/Fatal",
        "if lvl_ord >= 4 and cls._bt_capacity > 0 and cls._bt_auto_dump:",
        "if lvl_ord >= 99 and cls._bt_capacity > 0 and cls._bt_auto_dump:",
        "python",
    ),
    Mutant(
        "PY-03", "python", "sdks/python/logforge.py",
        "Flip every_n modulo check (== 0 -> != 0)",
        "if (count - 1) % n == 0:",
        "if (count - 1) % n != 0:",
        "python",
    ),
    Mutant(
        "PY-04", "python", "sdks/python/logforge.py",
        "Shrink first_n limit boundary (<= -> <)",
        "if count <= n:",
        "if count < n:",
        "python",
    ),
    Mutant(
        "PY-05", "python", "sdks/python/logforge.py",
        "Shrink zap sampling_initial boundary (> -> >=)",
        "if cnt > cfg.sampling_initial:",
        "if cnt >= cfg.sampling_initial:",
        "python",
    ),
    Mutant(
        "PY-06", "python", "sdks/python/logforge.py",
        "Widen module EnvFilter prefix match to naive substring (auth matches author)",
        'else (name_l == mod or name_l.startswith(mod + "."))',
        "else (mod in name_l)",
        "python",
    ),
    Mutant(
        "PY-07", "python", "sdks/python/logforge.py",
        "Invert _CatchContext sync wrapper reraise polarity",
        "                    if self._reraise:\n                        raise\n                    return self._default",
        "                    if not self._reraise:\n                        raise\n                    return self._default",
        "python",
    ),
    Mutant(
        "PY-08", "python", "sdks/python/logforge.py",
        "Bypass file retention pruning limit",
        "while len(rotated) > retention:",
        "while len(rotated) > retention + 100:",
        "python",
    ),

    # --- C++20 SDK (sdks/cpp/include/logforge.hpp) ---
    Mutant(
        "CPP-01", "cpp", "sdks/cpp/include/logforge.hpp",
        "Skip secret redaction in redact_record_if_enabled",
        "if (!cfg.redact_enabled || cfg.redact_keys.empty() || rec.properties.empty()) return;",
        "if (true || !cfg.redact_enabled || cfg.redact_keys.empty() || rec.properties.empty()) return;",
        "cpp",
    ),
    Mutant(
        "CPP-02", "cpp", "sdks/cpp/include/logforge.hpp",
        "Bypass is_module_disabled check (always returns false)",
        "        if (module_matches_pattern(logger_name, disabled)) {\n            return true;\n        }",
        "        if (module_matches_pattern(logger_name, disabled)) {\n            return false;\n        }",
        "cpp",
    ),
    Mutant(
        "CPP-03", "cpp", "sdks/cpp/include/logforge.hpp",
        "Widen module_matches_pattern to naive prefix without separator check",
        "        char sep = l_mod[l_pat.size()];\n        return sep == '.' || sep == ':' || sep == '/';",
        "        (void)l_mod;\n        return true;",
        "cpp",
    ),
    Mutant(
        "CPP-04", "cpp", "sdks/cpp/include/logforge.hpp",
        "Shrink zap sample_allow_locked sampling_initial boundary (<= -> <)",
        "if (bucket.count <= st.config.sampling_initial) return true;",
        "if (bucket.count < st.config.sampling_initial) return true;",
        "cpp",
    ),
    Mutant(
        "CPP-05", "cpp", "sdks/cpp/include/logforge.hpp",
        "Raise backtrace auto-dump threshold from >= Error to > Error (misses Error)",
        "if (static_cast<int>(level) >= static_cast<int>(LogLevel::Error)) {\n                if (!st.backtrace_ring.empty()) {",
        "if (static_cast<int>(level) > static_cast<int>(LogLevel::Error)) {\n                if (!st.backtrace_ring.empty()) {",
        "cpp",
    ),
    Mutant(
        "CPP-06", "cpp", "sdks/cpp/include/logforge.hpp",
        "Bypass file_retention pruning threshold",
        "if (retention > 0 && rotated.size() > retention) {",
        "if (retention > 0 && rotated.size() > retention + 100) {",
        "cpp",
    ),
    Mutant(
        "CPP-07", "cpp", "sdks/cpp/include/logforge.hpp",
        "Bypass sink per-sink min_level check in deliver_record",
        "if (static_cast<int>(rec.level) < static_cast<int>(s.min_level)) continue;",
        "if (static_cast<int>(rec.level) < 0) continue;",
        "cpp",
    ),
    Mutant(
        "CPP-08", "cpp", "sdks/cpp/include/logforge.hpp",
        "Flip LOGFORGE_EVERY_N modulo check (== 0 -> != 0)",
        "if ((_lf_cur % _lf_step) == 0) {",
        "if ((_lf_cur % _lf_step) != 0) {",
        "cpp",
    ),
    Mutant(
        "CPP-09", "cpp", "sdks/cpp/include/logforge.hpp",
        "Expand LOGFORGE_FIRST_N boundary (< -> <=)",
        "if (_lf_cur < static_cast<size_t>(n)) {",
        "if (_lf_cur <= static_cast<size_t>(n)) {",
        "cpp",
    ),

    # --- Rust SDK (sdks/rust/logforge/src/lib.rs) ---
    Mutant(
        "RS-SDK-01", "rust", "sdks/rust/logforge/src/lib.rs",
        "Bypass Rust SDK secret redaction",
        "if cfg.redact_enabled && !cfg.redact_keys.is_empty() {",
        "if false && cfg.redact_enabled && !cfg.redact_keys.is_empty() {",
        "rust_sdk",
    ),
    Mutant(
        "RS-SDK-02", "rust", "sdks/rust/logforge/src/lib.rs",
        "Raise Rust SDK backtrace auto-dump threshold (> Error instead of >= Error)",
        "let bt_dump = if level >= LogLevel::Error {",
        "let bt_dump = if level > LogLevel::Error {",
        "rust_sdk",
    ),
    Mutant(
        "RS-SDK-03", "rust", "sdks/rust/logforge/src/lib.rs",
        "Expand lf_first_n! boundary (< -> <=)",
        "if c < (($n) as u64) {",
        "if c <= (($n) as u64) {",
        "rust_sdk",
    ),
    Mutant(
        "RS-SDK-04", "rust", "sdks/rust/logforge/src/lib.rs",
        "Shrink zap sampling_initial boundary (> -> >=)",
        "if cnt > init && (thereafter == 0 || (cnt - init) % thereafter != 0) {",
        "if cnt >= init && (thereafter == 0 || (cnt - init) % thereafter != 0) {",
        "rust_sdk",
    ),

    # --- Rust Viewer / v3 Engines / Redact / Regex ---
    Mutant(
        "RS-ENG-01", "rust", "rust/logforge-viewer/src/redact.rs",
        "Bypass Rust RedactionPipeline.apply enabled check",
        "        if !self.config.enabled {\n            return;\n        }",
        "        if self.config.enabled || !self.config.enabled {\n            return;\n        }",
        "rust_viewer",
    ),
    Mutant(
        "RS-ENG-02", "rust", "rust/logforge-viewer/src/redact.rs",
        "Downgrade Rust RedactionMode::HmacHash to static string",
        "RedactionMode::HmacHash => {\n                let mac = hmac_sha256(&self.hmac_key_bytes, raw.as_bytes());",
        'RedactionMode::HmacHash => {\n                if true { return "[REDACTED]".to_string(); }\n                let mac = hmac_sha256(&self.hmac_key_bytes, raw.as_bytes());',
        "rust_viewer",
    ),
    Mutant(
        "RS-ENG-03", "rust", "rust/logforge-viewer/src/v3_engines.rs",
        "Bypass .lfcol magic header validation in decode_columnar",
        '    if payload.len() < LFCOL_MAGIC.len() || &payload[..LFCOL_MAGIC.len()] != LFCOL_MAGIC {\n        return Err("Invalid .lfcol columnar header.".into());\n    }',
        "    if payload.len() < LFCOL_MAGIC.len() {\n        return Err(\"Invalid .lfcol columnar header.\".into());\n    }",
        "rust_viewer",
    ),
    Mutant(
        "RS-ENG-04", "rust", "rust/logforge-viewer/src/v3_engines.rs",
        "Flip delta timestamp arithmetic sign in encode_columnar",
        "delta_ts.push(JsonValue::Int(e.timestamp_epoch_ms - prev_ts));",
        "delta_ts.push(JsonValue::Int(e.timestamp_epoch_ms + prev_ts));",
        "rust_viewer",
    ),
    Mutant(
        "RS-ENG-05", "rust", "rust/logforge-viewer/src/v3_engines.rs",
        "Disable EWMA change-point detector via unreachable threshold diff",
        "if z >= z_threshold && diff.abs() > 1e-4 {",
        "if z >= z_threshold + 1000.0 && diff.abs() > 1e-4 {",
        "rust_viewer",
    ),
    Mutant(
        "RS-ENG-06", "rust", "rust/logforge-viewer/src/regex.rs",
        "Break regex '+' quantifier minimum count (min: 1 -> min: 0)",
        "                    atom = Ast::Repeat {\n                        node: Box::new(atom),\n                        min: 1,\n                        max: None,\n                    };",
        "                    atom = Ast::Repeat {\n                        node: Box::new(atom),\n                        min: 0,\n                        max: None,\n                    };",
        "rust_viewer",
    ),

    # --- .NET 11 Core + StaticLogger ---
    Mutant(
        "NET-01", "dotnet", "src/LogForge.Core/Security/RedactionPipeline.cs",
        "Force RedactionPipeline.Apply to return event unredacted",
        "        if (!_options.Enabled)\n            return evt;",
        "        if (_options.Enabled || !_options.Enabled)\n            return evt;",
        "dotnet",
    ),
    Mutant(
        "NET-02", "dotnet", "src/LogForge.Core/Security/RedactionPipeline.cs",
        "Break RedactionPipeline.MatchesFieldPattern (always false)",
        "        if (MatchesFieldPattern(path))\n        {\n            changed = true;",
        "        if (false && MatchesFieldPattern(path))\n        {\n            changed = true;",
        "dotnet",
    ),
    Mutant(
        "NET-03", "dotnet", "src/LogForge.Core/Storage/ColumnarLogCodec.cs",
        "Bypass .lfcol magic header check in ColumnarLogCodec.Decode",
        'if (payload.Length < Magic.Length || !payload[..Magic.Length].SequenceEqual(Magic))\n            throw new InvalidDataException("Invalid .lfcol columnar header.");',
        'if (payload.Length < Magic.Length)\n            throw new InvalidDataException("Invalid .lfcol columnar header.");',
        "dotnet",
    ),
    Mutant(
        "NET-04", "dotnet", "src/LogForge.Core/Storage/ColumnarLogCodec.cs",
        "Flip delta timestamp subtraction in ColumnarLogCodec.Encode",
        "block.DeltaTimestampMs.Add(ts - prevTs);",
        "block.DeltaTimestampMs.Add(ts + prevTs);",
        "dotnet",
    ),
    Mutant(
        "NET-05", "dotnet", "src/LogForge.Core/Query/LogQueryEvaluator.cs",
        "Break numeric comparison operator >= -> > in LogQueryEvaluator",
        '">=" => aNum >= eNum,',
        '">=" => aNum > eNum,',
        "dotnet",
    ),
    Mutant(
        "NET-06", "dotnet", "src/LogForge.StaticLogger/Log.cs",
        "Widen C# EnvFilter module match to naive Contains substring",
        """                ? loggerName.StartsWith(kv.Key[..^1], StringComparison.OrdinalIgnoreCase)
                : (loggerName.Equals(kv.Key, StringComparison.OrdinalIgnoreCase) ||
                   loggerName.StartsWith(kv.Key + ".", StringComparison.OrdinalIgnoreCase));""",
        """                ? loggerName.StartsWith(kv.Key[..^1], StringComparison.OrdinalIgnoreCase)
                : loggerName.Contains(kv.Key, StringComparison.OrdinalIgnoreCase);""",
        "dotnet",
    ),
    Mutant(
        "NET-07", "dotnet", "src/LogForge.StaticLogger/Log.cs",
        "Raise C# backtrace auto-dump threshold (> Error instead of >= Error)",
        "if (level >= StaticLogLevel.Error && _btCapacity > 0 && _btAutoDump)",
        "if (level > StaticLogLevel.Error && _btCapacity > 0 && _btAutoDump)",
        "dotnet",
    ),
    Mutant(
        "NET-08", "dotnet", "src/LogForge.StaticLogger/Log.cs",
        "Shrink C# zap sampling_initial boundary (> -> >=)",
        "if (b.Count > cfg.SamplingInitial)",
        "if (b.Count >= cfg.SamplingInitial)",
        "dotnet",
    ),
    Mutant(
        "NET-09", "dotnet", "src/LogForge.StaticLogger/Log.cs",
        "Shrink C# FirstN limit boundary (<= -> <)",
        "if (count <= n)\n            Write(level, message, null, null, null, null, null, fields);",
        "if (count < n)\n            Write(level, message, null, null, null, null, null, fields);",
        "dotnet",
    ),

    # --- C++26 Reflection SDK (sdks/cpp26/include/logforge26.hpp) ---
    Mutant(
        "CPP26-01", "cpp26", "sdks/cpp26/include/logforge26.hpp",
        "Bypass parse_function_signature parameter stripping",
        "std::string_view head = (paren_pos != std::string_view::npos) ? trim_view(raw.substr(0, paren_pos)) : raw;",
        "std::string_view head = raw;",
        "cpp26",
    ),
    Mutant(
        "CPP26-02", "cpp26", "sdks/cpp26/include/logforge26.hpp",
        "Bypass Log26::log_fmt is_enabled fast-path gate",
        "    static void log_fmt(LogLevel lvl, FormatLoc<std::type_identity_t<Args>...> fmt_loc, Args&&... args) {\n        if (!Log::is_enabled(lvl)) return;",
        "    static void log_fmt(LogLevel lvl, FormatLoc<std::type_identity_t<Args>...> fmt_loc, Args&&... args) {\n        if (false && !Log::is_enabled(lvl)) return;",
        "cpp26",
    ),
    Mutant(
        "CPP26-03", "cpp26", "sdks/cpp26/include/logforge26.hpp",
        "Invert Log26::inspect_expected error check (!exp -> exp)",
        "if (!exp.has_value() && Log::is_enabled(LogLevel::Error)) {",
        "if (exp.has_value() && Log::is_enabled(LogLevel::Error)) {",
        "cpp26",
    ),

    # --- Slice A/B/C: GZip CRC32, WAL Hash Chain, C++ GZip Header ---
    Mutant(
        "RS-GZ-01", "rust", "rust/logforge-viewer/src/gzip.rs",
        "Bypass CRC32 verification check in gzip_decompress",
        "if actual_crc != expected_crc {",
        "if false && actual_crc != expected_crc {",
        "rust_viewer",
    ),
    Mutant(
        "RS-WAL-01", "rust", "rust/logforge-viewer/src/wal.rs",
        "Bypass SHA-256 hash-chain mismatch check in verify_hash_chain",
        "if !hash.eq_ignore_ascii_case(&recomputed) {",
        "if false && !hash.eq_ignore_ascii_case(&recomputed) {",
        "rust_viewer",
    ),
    Mutant(
        "CS-WAL-01", "dotnet", "src/LogForge.Core/Storage/DiskWalStore.cs",
        "Bypass SHA-256 hash-chain mismatch check in VerifyHashChain",
        "if (!string.Equals(storedHash, expected, StringComparison.Ordinal))",
        "if (false && !string.Equals(storedHash, expected, StringComparison.Ordinal))",
        "dotnet",
    ),
    Mutant(
        "CPP-GZ-01", "cpp", "sdks/cpp/include/logforge.hpp",
        "Corrupt RFC 1952 GZip magic byte (0x1F -> 0x00) in gzip_compress_bytes",
        "const uint8_t hdr[10] = { 0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF };",
        "const uint8_t hdr[10] = { 0x00, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF };",
        "cpp",
    ),
]


def _suite_env(suite: str) -> dict[str, str]:
    env = os.environ.copy()
    if suite == "dotnet":
        env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        env["DOTNET_NOLOGO"] = "1"
        env["DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE"] = "1"
        dn = os.path.join(SCRATCH, "dotnet")
        os.makedirs(dn, exist_ok=True)
        env["USERPROFILE"] = os.path.join(dn, "profile")
        env["APPDATA"] = os.path.join(dn, "appdata")
        env["LOCALAPPDATA"] = os.path.join(dn, "localappdata")
        env["NUGET_PACKAGES"] = os.path.join(dn, "nuget")
    elif suite in ("rust_sdk", "rust_viewer"):
        rt = os.path.join(SCRATCH, "rust_target")
        os.makedirs(rt, exist_ok=True)
        env["CARGO_TARGET_DIR"] = rt
    return env


def _run_suite(suite: str, timeout: int = 120) -> tuple[bool, str]:
    env = _suite_env(suite)
    if suite == "python":
        cmd: list[str] | str = [sys.executable, "-m", "unittest", "discover", "-s", "sdks/python", "-q"]
        shell = False
    elif suite == "cpp":
        cpp_out = os.path.join(SCRATCH, "cpp_out")
        os.makedirs(cpp_out, exist_ok=True)
        exe = os.path.join(cpp_out, "mut_test_logforge.exe")
        obj = os.path.join(cpp_out, "mut_test_logforge.obj")
        cmd = (
            f'cmd /c "call "{VCVARS64}" >nul && '
            f'cl /nologo /std:c++20 /EHsc /W4 /I sdks\\cpp\\include sdks\\cpp\\tests\\test_logforge.cpp '
            f'/Fe:{exe} /Fo:{obj} && {exe}"'
        )
        shell = False
    elif suite == "cpp26":
        cpp_out = os.path.join(SCRATCH, "cpp_out")
        os.makedirs(cpp_out, exist_ok=True)
        exe = os.path.join(cpp_out, "mut_test_logforge26.exe")
        obj = os.path.join(cpp_out, "mut_test_logforge26.obj")
        cmd = (
            f'cmd /c "call "{VCVARS64}" >nul && '
            f'cl /nologo /std:c++latest /EHsc /W4 /Zc:__cplusplus /I sdks\\cpp26\\include /I sdks\\cpp\\include '
            f'sdks\\cpp26\\tests\\test_logforge26.cpp /Fe:{exe} /Fo:{obj} && {exe}"'
        )
        shell = False
    elif suite == "rust_sdk":
        cmd = (
            f'cmd /c "call "{VCVARS64}" >nul && set PATH=%USERPROFILE%\\.cargo\\bin;%PATH% && '
            f'cargo test --offline --manifest-path sdks\\rust\\logforge\\Cargo.toml --quiet"'
        )
        shell = False
    elif suite == "rust_viewer":
        cmd = (
            f'cmd /c "call "{VCVARS64}" >nul && set PATH=%USERPROFILE%\\.cargo\\bin;%PATH% && '
            f'cargo test --offline --manifest-path rust\\logforge-viewer\\Cargo.toml --quiet"'
        )
        shell = False
    elif suite == "dotnet":
        cmd = (
            "dotnet build tests/LogForge.Tests/LogForge.Tests.csproj -c Release "
            "--no-restore --disable-build-servers -p:UseSharedCompilation=false -m:1 "
            "&& dotnet run --project tests/LogForge.Tests/LogForge.Tests.csproj -c Release --no-build"
        )
        # Execute via powershell or cmd cleanly
        cmd = f'cmd /c "{cmd}"'
        shell = False
    else:
        raise ValueError(f"Unknown suite: {suite}")

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            shell=shell,
        )
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode == 0, out
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            proc.kill()
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        return False, f"TIMEOUT after {timeout}s (process tree terminated)"


def main() -> int:
    parser = argparse.ArgumentParser(description="LogForge Multi-Language Directed Mutation Runner")
    parser.add_argument("--lang", choices=["all", "python", "cpp", "cpp26", "rust", "dotnet"], default="all")
    parser.add_argument("--json", dest="json_path", default=None)
    parser.add_argument("--fail-on-survivor", action="store_true")
    args = parser.parse_args()

    selected = [m for m in MUTANTS if args.lang == "all" or m.lang == args.lang]
    if not selected:
        print("No mutants selected.")
        return 1

    suites_needed = []
    for m in selected:
        if m.suite not in suites_needed:
            suites_needed.append(m.suite)

    print(f"[Mutate] Verifying baselines for suites: {suites_needed}", flush=True)
    for s in suites_needed:
        t0 = time.monotonic()
        ok, out = _run_suite(s)
        dt = time.monotonic() - t0
        if not ok:
            print(f"[Mutate] BASELINE FAILED for suite '{s}' in {dt:.1f}s:\n{out}", flush=True)
            return 2
        print(f"[Mutate] Baseline OK for '{s}' ({dt:.1f}s)", flush=True)

    results = []
    killed = 0
    survived = 0
    invalid = 0

    for idx, m in enumerate(selected, 1):
        fpath = os.path.join(ROOT, m.file)
        with open(fpath, "r", encoding="utf-8", newline="") as fh:
            original = fh.read()

        cnt = original.count(m.find)
        if cnt != 1:
            print(f"  [{idx:02d}/{len(selected):02d}] {m.id} INVALID TARGET (matches={cnt}) in {m.file}: {m.description}")
            results.append({"id": m.id, "lang": m.lang, "file": m.file, "status": "INVALID", "description": m.description})
            invalid += 1
            continue

        mutated = original.replace(m.find, m.replace, 1)
        t0 = time.monotonic()
        try:
            with open(fpath, "w", encoding="utf-8", newline="") as fh:
                fh.write(mutated)
            ok, out = _run_suite(m.suite)
        finally:
            with open(fpath, "w", encoding="utf-8", newline="") as fh:
                fh.write(original)

        dt = time.monotonic() - t0
        status = "SURVIVED" if ok else "KILLED"
        if status == "KILLED":
            killed += 1
        else:
            survived += 1
        print(f"  [{idx:02d}/{len(selected):02d}] {m.id:10s} [{status:8s}] ({dt:4.1f}s) {m.description}", flush=True)
        results.append({
            "id": m.id,
            "lang": m.lang,
            "file": m.file,
            "suite": m.suite,
            "status": status,
            "elapsedSec": round(dt, 2),
            "description": m.description,
        })

    total = killed + survived + invalid
    pct = (100.0 * killed / total) if total else 0.0
    print(f"\n[Mutate] Summary: Killed={killed}/{total} ({pct:.1f}%), Survived={survived}, Invalid={invalid}")

    if args.json_path:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_path)), exist_ok=True)
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(
                {"killed": killed, "survived": survived, "invalid": invalid, "total": total, "scorePct": round(pct, 2), "mutants": results},
                fh,
                indent=2,
            )

    if args.fail_on_survivor and (survived > 0 or invalid > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
