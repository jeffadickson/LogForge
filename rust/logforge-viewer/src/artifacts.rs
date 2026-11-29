//! Opens screenshots, Playwright traces (.zip), files, and URLs from a log event.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::JsonValue;
use crate::model::LogArtifact;

#[derive(Debug, Clone)]
pub struct ArtifactOpenResult {
    pub success: bool,
    pub command_used: String,
    pub message: String,
}

impl ArtifactOpenResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("success".into(), JsonValue::Bool(self.success));
        obj.insert("commandUsed".into(), JsonValue::Str(self.command_used.clone()));
        obj.insert("message".into(), JsonValue::Str(self.message.clone()));
        JsonValue::Object(obj)
    }
}

pub fn open_artifact(artifact: &LogArtifact) -> ArtifactOpenResult {
    if artifact.path.trim().is_empty() {
        return ArtifactOpenResult {
            success: false,
            command_used: String::new(),
            message: "Artifact path is empty.".into(),
        };
    }

    if artifact.kind == LogArtifact::KIND_URL
        || artifact.path.starts_with("http://")
        || artifact.path.starts_with("https://")
    {
        return launch_os_shell(&artifact.path);
    }

    let path = Path::new(&artifact.path);
    if !path.exists() {
        return ArtifactOpenResult {
            success: false,
            command_used: String::new(),
            message: format!("Artifact file not found: {}", path.display()),
        };
    }

    let full = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string();

    if artifact.kind == LogArtifact::KIND_PLAYWRIGHT_TRACE {
        if let Some(exe) = find_executable("playwright").or_else(|| find_executable("npx")) {
            let is_npx = exe
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("npx"))
                .unwrap_or(false);
            let mut cmd = Command::new(&exe);
            let cmd_desc = if is_npx {
                cmd.args(["playwright", "show-trace", &full]);
                format!("{} playwright show-trace \"{}\"", exe.display(), full)
            } else {
                cmd.args(["show-trace", &full]);
                format!("{} show-trace \"{}\"", exe.display(), full)
            };
            if cmd.spawn().is_ok() {
                return ArtifactOpenResult {
                    success: true,
                    command_used: cmd_desc,
                    message: format!(
                        "Launched Playwright Trace Viewer for {}",
                        path.file_name().and_then(|s| s.to_str()).unwrap_or(&full)
                    ),
                };
            }
        }
    }

    launch_os_shell(&full)
}

fn launch_os_shell(target: &str) -> ArtifactOpenResult {
    #[cfg(target_os = "windows")]
    let res = Command::new("cmd").args(["/C", "start", "", target]).spawn();
    #[cfg(target_os = "macos")]
    let res = Command::new("open").arg(target).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let res = Command::new("xdg-open").arg(target).spawn();

    match res {
        Ok(_) => ArtifactOpenResult {
            success: true,
            command_used: target.to_string(),
            message: format!("Opened {target} with default OS handler."),
        },
        Err(e) => ArtifactOpenResult {
            success: false,
            command_used: target.to_string(),
            message: format!("Failed to open {target}: {e}"),
        },
    }
}

fn find_executable(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let exts: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ""]
    } else {
        &[""]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
