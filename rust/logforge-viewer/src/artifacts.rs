//! Opens screenshots, Playwright traces (.zip), files, and URLs from a log event,
//! enforcing configurable path allowlists and extension policies.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::json::JsonValue;
use crate::model::LogArtifact;

pub const DEFAULT_ALLOWED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "gif", "svg",
    "zip", "json", "ndjson", "log", "txt",
    "har", "trace", "mp4", "webm", "html", "xml", "csv",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactValidationError {
    InvalidPath,
    NotFound,
    ExtensionBlocked,
    OutsideAllowedRoots,
    SymlinkError,
}

#[derive(Debug, Clone)]
pub struct ArtifactPolicy {
    pub allowed_roots: Vec<PathBuf>,
    pub require_allowed_roots: bool,
    pub allow_urls: bool,
    pub allowed_extensions: HashSet<String>,
}

impl Default for ArtifactPolicy {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            require_allowed_roots: false,
            allow_urls: true,
            allowed_extensions: DEFAULT_ALLOWED_EXTENSIONS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl ArtifactPolicy {
    pub fn validate_local_file(&self, raw_path: &str) -> Result<PathBuf, (ArtifactValidationError, String)> {
        if raw_path.trim().is_empty() {
            return Err((ArtifactValidationError::InvalidPath, "Artifact path is empty.".into()));
        }

        let p = Path::new(raw_path);
        if !p.exists() {
            return Err((
                ArtifactValidationError::NotFound,
                format!("Artifact file not found: {}", p.display()),
            ));
        }

        let canon = fs::canonicalize(p).map_err(|e| {
            (
                ArtifactValidationError::SymlinkError,
                format!("Failed to canonicalize artifact path: {e}"),
            )
        })?;

        if !canon.is_file() {
            return Err((
                ArtifactValidationError::NotFound,
                format!("Artifact target is not a file: {}", canon.display()),
            ));
        }

        if !self.allowed_extensions.is_empty() {
            let ext = canon
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if ext.is_empty() || !self.allowed_extensions.contains(&ext) {
                return Err((
                    ArtifactValidationError::ExtensionBlocked,
                    format!("Artifact extension '.{ext}' is blocked by ArtifactPolicy."),
                ));
            }
        }

        if self.require_allowed_roots || !self.allowed_roots.is_empty() {
            if self.allowed_roots.is_empty() {
                return Err((
                    ArtifactValidationError::OutsideAllowedRoots,
                    "Artifact access denied: strict policy enabled with no allowed roots.".into(),
                ));
            }

            let abs_raw = if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(p))
                    .unwrap_or_else(|_| p.to_path_buf())
            };

            let mut inside = false;
            for root in &self.allowed_roots {
                let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                if canon.starts_with(&canon_root) {
                    // Ensure symlink source wasn't referenced outside allowed roots if uncanonicalized
                    if p == canon || !abs_raw.exists() || abs_raw.starts_with(&canon_root) || abs_raw.starts_with(root) {
                        inside = true;
                        break;
                    }
                }
            }

            if !inside {
                return Err((
                    ArtifactValidationError::OutsideAllowedRoots,
                    format!("Artifact path '{}' is outside configured allowed roots.", canon.display()),
                ));
            }
        }

        Ok(canon)
    }
}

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
    open_artifact_with_policy(artifact, &ArtifactPolicy::default())
}

pub fn open_artifact_with_policy(artifact: &LogArtifact, policy: &ArtifactPolicy) -> ArtifactOpenResult {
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
        if !policy.allow_urls {
            return ArtifactOpenResult {
                success: false,
                command_used: String::new(),
                message: "Opening URL artifacts is blocked by ArtifactPolicy.".into(),
            };
        }
        return launch_os_shell(&artifact.path);
    }

    let canon = match policy.validate_local_file(&artifact.path) {
        Ok(p) => p,
        Err((_, msg)) => {
            return ArtifactOpenResult {
                success: false,
                command_used: String::new(),
                message: msg,
            };
        }
    };

    let full = canon.display().to_string();
    let file_name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&full);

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
                    message: format!("Launched Playwright Trace Viewer for {file_name}"),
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
