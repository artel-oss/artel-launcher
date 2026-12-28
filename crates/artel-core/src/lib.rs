use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use sysinfo::{Pid, System};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArtelError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("App not found in registry: {0}")]
    AppNotFound(String),
    #[error("Version {1} not found for app {0}")]
    VersionNotFound(String, String),
    #[error("No compatible artifact for {app} ({os}/{arch})")]
    NoArtifact {
        app: String,
        os: String,
        arch: String,
    },
    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("App {0} is currently running (PID {1}). Stop it first.")]
    AppRunning(String, u32),
    #[error("App {0} is not installed")]
    NotInstalled(String),
    #[error("Invalid registry: {0}")]
    InvalidRegistry(String),
    #[error("Invalid registry signature: {0}")]
    InvalidSignature(String),
    #[error("Operation cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, ArtelError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    pub schema_version: u32,
    pub generated_at: String,
    pub apps: Vec<AppEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureItem {
    pub title: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenshotItem {
    pub url: String,
    #[serde(default)]
    pub caption: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub tagline: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub features: Vec<FeatureItem>,
    #[serde(default)]
    pub screenshots: Vec<ScreenshotItem>,
    pub repo: String,
    pub runtime: RuntimeKind,
    #[serde(default)]
    pub preserve_files: Vec<String>,
    #[serde(default)]
    pub default_args: Vec<String>,
    #[serde(default)]
    pub health_url: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    pub versions: Vec<VersionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeKind {
    Native,
    BundledJvm,
    Jvm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionEntry {
    pub version: String,
    pub released_at: String,
    #[serde(default)]
    pub notes: String,
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub os: String,
    pub arch: String,
    #[serde(rename = "type")]
    pub kind: ArtifactType,
    pub url: String,
    #[serde(default)]
    pub sha256: Option<String>,
    pub size: u64,
    pub entry: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactType {
    Zip,
    #[serde(rename = "tar.gz")]
    TarGz,
    Binary,
    Jar,
}

pub const DEFAULT_REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/artel-oss/.github/main/registry/registry.json";
/// Fallback feed on github.com/releases for corporate networks that block raw.githubusercontent.com.
pub const FALLBACK_REGISTRY_URL: &str =
    "https://github.com/artel-oss/.github/releases/download/registry-latest/registry.json";
/// Pinned Ed25519 minisign public key for `registry.json.sig`.
pub const DEFAULT_REGISTRY_PUBKEY: Option<&str> = Some(
    "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDE0MzRFQTM5M0M1MUUyNDcKUldSSDRsRThPZW8wRlBscWwrQzd4S1ZZUWRESHlHNkVjSVJzWllkSmlOeHRUTFBVekxralVkVUoK",
);
pub const DEFAULT_LAUNCHER_UPDATE_URL: &str =
    "https://github.com/artel-oss/artel-launcher/releases/latest/download/latest.json";
pub const MAX_REGISTRY_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_REGISTRY_APPS: usize = 64;

fn decode_minisign_text(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("untrusted comment:") {
        return Ok(trimmed.to_string());
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|e| ArtelError::InvalidSignature(format!("base64 decode failed: {e}")))?;
    String::from_utf8(decoded)
        .map_err(|e| ArtelError::InvalidSignature(format!("invalid UTF-8 in minisign blob: {e}")))
}

/// Verifies raw `registry.json` bytes against a Minisign Ed25519 signature.
/// Accepts either raw minisign text or Tauri-style base64-encoded key/signature blobs.
pub fn verify_registry_signature(bytes: &[u8], sig_raw: &str, pubkey_raw: &str) -> Result<()> {
    let pk_trimmed = pubkey_raw.trim();
    let public_key = if pk_trimmed.starts_with("untrusted comment:") {
        PublicKey::decode(pk_trimmed)
    } else if let Some(as_utf8) = BASE64_STANDARD
        .decode(pk_trimmed)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| s.trim_start().starts_with("untrusted comment:"))
    {
        PublicKey::decode(as_utf8.trim())
    } else {
        PublicKey::from_base64(pk_trimmed)
    }
    .map_err(|e| ArtelError::InvalidSignature(format!("invalid public key: {e}")))?;

    let sig_text = decode_minisign_text(sig_raw)?;
    let signature = Signature::decode(sig_text.trim())
        .map_err(|e| ArtelError::InvalidSignature(format!("invalid signature format: {e}")))?;

    public_key
        .verify(bytes, &signature, false)
        .map_err(|e| ArtelError::InvalidSignature(format!("verification failed: {e}")))
}

pub fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    path.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    })
}

pub const MAX_SIG_BYTES: usize = 16 * 1024;
pub const MAX_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MAX_EXTRACT_ENTRIES: usize = 50_000;

pub fn is_safe_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && !version.contains("..")
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

pub fn validate_app_entry(app: &AppEntry) -> Result<()> {
    validate_app_entry_with_mirror(app, None)
}

pub fn validate_app_entry_with_mirror(app: &AppEntry, mirror_dir: Option<&Path>) -> Result<()> {
    if !is_safe_id(&app.id) {
        return Err(ArtelError::InvalidRegistry(format!(
            "unsafe app id '{}'",
            app.id
        )));
    }
    if let Some(hu) = &app.health_url {
        if !is_http_url(hu) || hu.chars().any(|c| c.is_control()) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe health_url '{hu}' in '{}'",
                app.id
            )));
        }
    }
    if let Some(icon) = &app.icon {
        if !icon.starts_with("https://") || icon.chars().any(|c| c.is_control()) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe icon '{icon}' in '{}'",
                app.id
            )));
        }
    }
    for sc in &app.screenshots {
        if !sc.url.starts_with("https://") || sc.url.chars().any(|c| c.is_control()) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe screenshot url '{}' in '{}'",
                sc.url, app.id
            )));
        }
    }
    for pf in &app.preserve_files {
        if !is_safe_rel_path(pf) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe preserve_files path '{pf}' in '{}'",
                app.id
            )));
        }
    }
    for ver in &app.versions {
        if !is_safe_version(&ver.version) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe version '{}' in '{}'",
                ver.version, app.id
            )));
        }
        for art in &ver.artifacts {
            if !is_safe_rel_path(&art.entry) {
                return Err(ArtelError::InvalidRegistry(format!(
                    "unsafe entry '{}' in '{}'",
                    art.entry, app.id
                )));
            }
            if !art.url.is_empty() {
                if art.url.chars().any(|c| c.is_control()) {
                    return Err(ArtelError::InvalidRegistry(format!(
                        "unsafe artifact url in '{}'",
                        app.id
                    )));
                }
                if is_http_url(&art.url) {
                    let parsed = reqwest::Url::parse(&art.url).map_err(|_| {
                        ArtelError::InvalidRegistry(format!(
                            "invalid artifact url '{}' in '{}'",
                            art.url, app.id
                        ))
                    })?;
                    let is_loopback = matches!(
                        parsed.host_str(),
                        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
                    );
                    if parsed.scheme() == "http" && !is_loopback {
                        return Err(ArtelError::InvalidRegistry(format!(
                            "insecure artifact url '{}' in '{}'",
                            art.url, app.id
                        )));
                    }
                } else if !is_safe_rel_path(&art.url) {
                    let allowed_local = mirror_dir.is_some_and(|root| {
                        let Ok(canon_root) = fs::canonicalize(root) else {
                            return false;
                        };
                        let Ok(canon_art) = fs::canonicalize(&art.url) else {
                            return false;
                        };
                        canon_art.starts_with(&canon_root) && canon_art.is_file()
                    });
                    if !allowed_local {
                        // Reject absolute local/UNC paths outside the configured mirror dir.
                        return Err(ArtelError::InvalidRegistry(format!(
                            "unsafe artifact path '{}' in '{}'",
                            art.url, app.id
                        )));
                    }
                }
            }
            if let Some(sha) = &art.sha256 {
                if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArtelError::InvalidRegistry(format!(
                        "invalid sha256 '{sha}' in '{}'",
                        app.id
                    )));
                }
            }
        }
    }
    Ok(())
}

pub fn validate_registry(reg: &Registry) -> Result<()> {
    if reg.apps.len() > MAX_REGISTRY_APPS {
        return Err(ArtelError::InvalidRegistry(format!(
            "too many apps ({} > {MAX_REGISTRY_APPS})",
            reg.apps.len()
        )));
    }
    for app in &reg.apps {
        validate_app_entry(app)?;
    }
    Ok(())
}

fn default_locale() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LauncherConfig {
    pub registry_source: String,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default)]
    pub mirror_dir: String,
}

impl Default for LauncherConfig {
    fn default() -> Self {
        Self {
            registry_source: DEFAULT_REGISTRY_URL.to_string(),
            locale: default_locale(),
            mirror_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorReport {
    pub apps_exported: usize,
    pub artifacts_exported: usize,
    pub launcher_exported: bool,
    pub manifest_path: String,
    #[serde(default)]
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStorageEntry {
    pub id: String,
    pub size_bytes: u64,
    pub versions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageInfo {
    pub data_dir: String,
    pub apps_dir: String,
    pub staging_dir: String,
    pub config_path: String,
    pub cache_path: String,
    pub staging_bytes: u64,
    pub total_apps_bytes: u64,
    pub apps: Vec<AppStorageEntry>,
}

pub fn is_http_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LauncherState {
    pub apps: BTreeMap<String, InstalledApp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub current_version: String,
    pub installed_versions: Vec<String>,
    pub entry: String,
    #[serde(default)]
    pub version_entries: BTreeMap<String, String>,
    #[serde(default)]
    pub launch_args: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub pid_start_time: Option<u64>,
    #[serde(default)]
    pub pid_exe: Option<String>,
    #[serde(default)]
    pub custom_dir: Option<String>,
}

pub fn legacy_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ArtelLauncher")
}

pub fn default_data_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("ARTEL_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_dir);
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Artel")
        .join("Launcher")
}

pub fn default_apps_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("ARTEL_APPS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_dir);
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Artel")
        .join("Apps")
}

fn state_has_apps(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<LauncherState>(&s).ok())
        .is_some_and(|st| !st.apps.is_empty())
}

fn move_entry_best_effort(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if src.is_file() {
        fs::copy(src, dst)?;
        let _ = fs::remove_file(src);
        Ok(())
    } else {
        copy_dir_all_recursive(src, dst)?;
        let _ = fs::remove_dir_all(src);
        Ok(())
    }
}

fn copy_dir_all_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all_recursive(&entry.path(), &dst_path)?;
        } else if !dst_path.exists() {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

/// Safe, idempotent item-by-item merge migration:
/// - `legacy_dir/*` -> `new_data_dir/*` (even if `new_data_dir` already exists!)
/// - `legacy_dir/apps/*` and `new_data_dir/apps/*` -> `new_apps_dir/*`
pub fn migrate_dirs(legacy_dir: &Path, new_data_dir: &Path, new_apps_dir: &Path) {
    let _ = fs::create_dir_all(new_data_dir);
    let _ = fs::create_dir_all(new_apps_dir);

    // 1. Migrate launcher files from legacy `ArtelLauncher/` -> `Artel/Launcher/`
    if legacy_dir.exists() {
        for name in [
            "config.json",
            "registry.cache.json",
            "registry.cache.json.sig",
        ] {
            let src = legacy_dir.join(name);
            let dst = new_data_dir.join(name);
            if src.exists() && !dst.exists() {
                let _ = move_entry_best_effort(&src, &dst);
            }
        }

        let old_state = legacy_dir.join("state.json");
        let new_state = new_data_dir.join("state.json");
        if old_state.exists() && (!new_state.exists() || (!state_has_apps(&new_state) && state_has_apps(&old_state))) {
            if new_state.exists() {
                let _ = fs::remove_file(&new_state);
            }
            let _ = move_entry_best_effort(&old_state, &new_state);
        }

        for dir_name in ["logs", "staging"] {
            let src = legacy_dir.join(dir_name);
            let dst = new_data_dir.join(dir_name);
            if src.exists() {
                if !dst.exists() {
                    let _ = move_entry_best_effort(&src, &dst);
                } else if src.is_dir() && dst.is_dir() {
                    if copy_dir_all_recursive(&src, &dst).is_ok() {
                        let _ = fs::remove_dir_all(&src);
                    }
                }
            }
        }
    }

    // 2. Migrate installed apps from both `ArtelLauncher/apps/*` and `Artel/Launcher/apps/*` -> `Artel/Apps/*`
    for old_apps in [legacy_dir.join("apps"), new_data_dir.join("apps")] {
        if !old_apps.exists() || old_apps == new_apps_dir {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&old_apps) {
            for entry in entries.flatten() {
                let src = entry.path();
                let dst = new_apps_dir.join(entry.file_name());
                if !dst.exists() {
                    let _ = move_entry_best_effort(&src, &dst);
                } else if src.is_dir() && dst.is_dir() {
                    if copy_dir_all_recursive(&src, &dst).is_ok() {
                        let _ = fs::remove_dir_all(&src);
                    }
                }
            }
        }
        if fs::read_dir(&old_apps).is_ok_and(|mut it| it.next().is_none()) {
            let _ = fs::remove_dir(&old_apps);
        }
    }

    // 3. Remove legacy root if completely drained
    if legacy_dir.exists() && fs::read_dir(legacy_dir).is_ok_and(|mut it| it.next().is_none()) {
        let _ = fs::remove_dir(legacy_dir);
    }
}

/// Runs startup migration across `ArtelLauncher/` -> `Artel/Launcher/` and `apps/` -> `Artel/Apps/`.
pub fn migrate_legacy_data_dir() {
    migrate_dirs(&legacy_data_dir(), &default_data_dir(), &default_apps_dir());
}

/// Standard §6 ECOSYSTEM_RULES OS directories for a child application's user data/logs/cache.
pub fn app_user_data_dirs(app_id: &str, app_name: &str) -> Vec<PathBuf> {
    if !is_safe_id(app_id) {
        return Vec::new();
    }
    let clean_name: String = app_name
        .strip_prefix("Artel ")
        .unwrap_or(app_name)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if clean_name.is_empty()
        || matches!(
            clean_name.to_ascii_lowercase().as_str(),
            "launcher" | "apps" | "artel"
        )
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local) = dirs::data_local_dir() {
            out.push(local.join("Artel").join(&clean_name));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            let lib = home.join("Library");
            out.push(lib.join("Application Support").join("Artel").join(&clean_name));
            out.push(lib.join("Logs").join("Artel").join(&clean_name));
            out.push(lib.join("Caches").join("Artel").join(&clean_name));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(cfg) = dirs::config_dir() {
            out.push(cfg.join("artel").join(app_id));
        }
        if let Some(data) = dirs::data_dir() {
            out.push(data.join("artel").join(app_id));
        }
        if let Some(state) = dirs::state_dir() {
            out.push(state.join("artel").join(app_id));
        }
        if let Some(cache) = dirs::cache_dir() {
            out.push(cache.join("artel").join(app_id));
        }
    }
    out
}

pub fn current_os() -> &'static str {
    match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "macos",
        _ => "linux",
    }
}

pub fn current_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

pub fn select_artifact<'a>(app_id: &str, version: &'a VersionEntry) -> Result<&'a Artifact> {
    let os = current_os();
    let arch = current_arch();

    version
        .artifacts
        .iter()
        .find(|a| a.os == os && a.arch == arch)
        .or_else(|| version.artifacts.iter().find(|a| a.os == "any" && a.arch == "any"))
        .ok_or_else(|| ArtelError::NoArtifact {
            app: app_id.to_string(),
            os: os.to_string(),
            arch: arch.to_string(),
        })
}

pub struct LauncherCore {
    pub data_dir: PathBuf,
    apps_dir_override: Option<PathBuf>,
    http: reqwest::Client,
}

impl LauncherCore {
    pub fn new(data_dir: PathBuf) -> Self {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects");
            }
            if let Some(prev) = attempt.previous().last() {
                if prev.scheme() == "https" && attempt.url().scheme() == "http" {
                    let is_loopback = matches!(
                        attempt.url().host_str(),
                        Some("127.0.0.1") | Some("localhost") | Some("[::1]")
                    );
                    if !is_loopback {
                        return attempt.error("blocked HTTPS to HTTP redirect downgrade");
                    }
                }
            }
            attempt.follow()
        });
        let http = reqwest::Client::builder()
            .user_agent("artel-launcher/0.1.0")
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(180))
            .redirect(redirect_policy)
            .build()
            .unwrap_or_default();
        Self {
            data_dir,
            apps_dir_override: None,
            http,
        }
    }

    pub fn new_with_apps_dir(data_dir: PathBuf, apps_dir: PathBuf) -> Self {
        let mut core = Self::new(data_dir);
        core.apps_dir_override = Some(apps_dir);
        core
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join("config.json")
    }

    pub fn registry_cache_path(&self) -> PathBuf {
        self.data_dir.join("registry.cache.json")
    }

    pub fn load_config(&self) -> Result<LauncherConfig> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(LauncherConfig::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_config(&self, config: &LauncherConfig) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = self
            .data_dir
            .join(format!("config.json.{}.{nonce}.tmp", std::process::id()));
        fs::write(&tmp, serde_json::to_vec_pretty(config)?)?;
        if let Err(err) = fs::rename(&tmp, self.config_path()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn apps_dir(&self) -> PathBuf {
        self.apps_dir_override
            .clone()
            .unwrap_or_else(|| self.data_dir.join("apps"))
    }

    pub fn version_dir(&self, app_id: &str, version: &str) -> PathBuf {
        self.apps_dir().join(app_id).join(version)
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("staging")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// Appends a timestamped line to `logs/launcher.log`, rotating to `launcher.log.1` above 1 MiB.
    pub fn log_event(&self, level: &str, message: &str) {
        const MAX_LOG_BYTES: u64 = 1024 * 1024;
        let dir = self.logs_dir();
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let log_path = dir.join("launcher.log");
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() >= MAX_LOG_BYTES {
                let rotated = dir.join("launcher.log.1");
                let _ = fs::remove_file(&rotated);
                let _ = fs::rename(&log_path, &rotated);
            }
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let _ = writeln!(file, "[{ts}] [{level}] {message}");
        }
    }

    pub fn load_state(&self) -> Result<LauncherState> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(LauncherState::default());
        }
        let raw = fs::read_to_string(&path)?;
        match serde_json::from_str(&raw) {
            Ok(st) => Ok(st),
            Err(err) => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let backup = self.data_dir.join(format!("state.json.corrupt-{ts}"));
                let _ = fs::rename(&path, &backup);
                self.log_event(
                    "ERROR",
                    &format!(
                        "Corrupt state.json quarantined to {}: {err}",
                        backup.display()
                    ),
                );
                Ok(LauncherState::default())
            }
        }
    }

    pub fn save_state(&self, state: &LauncherState) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = self
            .data_dir
            .join(format!("state.json.{}.{nonce}.tmp", std::process::id()));
        fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
        if let Err(err) = fs::rename(&tmp, self.state_path()) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }

    pub async fn fetch_registry(&self, url: &str) -> Result<Registry> {
        let (reg, _) = self
            .fetch_registry_verified(url, DEFAULT_REGISTRY_PUBKEY, false)
            .await?;
        Ok(reg)
    }

    pub async fn fetch_registry_verified(
        &self,
        url: &str,
        pubkey: Option<&str>,
        require_signature: bool,
    ) -> Result<(Registry, Option<String>)> {
        let (reg, _raw, sig) = self
            .fetch_registry_bytes_verified(url, pubkey, require_signature)
            .await?;
        Ok((reg, sig))
    }

    async fn fetch_registry_bytes_verified(
        &self,
        url: &str,
        pubkey: Option<&str>,
        require_signature: bool,
    ) -> Result<(Registry, Vec<u8>, Option<String>)> {
        let resp = self.http.get(url).send().await?.error_for_status()?;
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_REGISTRY_BYTES {
                return Err(ArtelError::InvalidRegistry(format!(
                    "registry exceeds {MAX_REGISTRY_BYTES} bytes ({len})"
                )));
            }
        }
        let is_html_resp = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
        let bytes = resp.bytes().await?.to_vec();
        if bytes.len() > MAX_REGISTRY_BYTES {
            return Err(ArtelError::InvalidRegistry(format!(
                "registry exceeds {MAX_REGISTRY_BYTES} bytes ({})",
                bytes.len()
            )));
        }
        if is_html_resp || bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<') {
            return Err(ArtelError::InvalidRegistry(
                "received HTML instead of registry JSON (possible proxy/firewall block)".to_string(),
            ));
        }

        let mut sig_opt = None;
        if let Some(pk) = pubkey {
            let sig_url = format!("{url}.sig");
            match self.http.get(&sig_url).send().await {
                Ok(sig_resp) if sig_resp.status().is_success() => {
                    let sig_is_html = sig_resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
                    if let Some(len) = sig_resp.content_length() {
                        if len as usize > MAX_SIG_BYTES {
                            return Err(ArtelError::InvalidSignature(format!(
                                "signature exceeds {MAX_SIG_BYTES} bytes ({len})"
                            )));
                        }
                    }
                    let sig_bytes = sig_resp.bytes().await?;
                    if sig_bytes.len() > MAX_SIG_BYTES {
                        return Err(ArtelError::InvalidSignature(format!(
                            "signature exceeds {MAX_SIG_BYTES} bytes ({})",
                            sig_bytes.len()
                        )));
                    }
                    let sig_text = String::from_utf8(sig_bytes.to_vec()).map_err(|_| {
                        ArtelError::InvalidSignature("signature is not valid UTF-8".to_string())
                    })?;
                    if sig_is_html || sig_text.trim_start().starts_with('<') {
                        return Err(ArtelError::InvalidRegistry(
                            "received HTML instead of signature (possible proxy/firewall block)"
                                .to_string(),
                        ));
                    }
                    verify_registry_signature(&bytes, &sig_text, pk)?;
                    sig_opt = Some(sig_text);
                }
                Ok(_) | Err(_) if require_signature => {
                    return Err(ArtelError::InvalidSignature(
                        "failed to fetch required registry.json.sig".to_string(),
                    ));
                }
                _ => {}
            }
            if require_signature && sig_opt.is_none() {
                return Err(ArtelError::InvalidSignature(
                    "missing registry.json.sig".to_string(),
                ));
            }
        } else if require_signature {
            return Err(ArtelError::InvalidSignature(
                "signature required but no public key configured".to_string(),
            ));
        }

        let reg: Registry = serde_json::from_slice(&bytes)?;
        validate_registry(&reg)?;
        Ok((reg, bytes, sig_opt))
    }

    pub fn load_registry_file(&self, path: &Path) -> Result<Registry> {
        self.load_registry_file_verified(path, DEFAULT_REGISTRY_PUBKEY, false)
    }

    pub fn load_registry_file_verified(
        &self,
        path: &Path,
        pubkey: Option<&str>,
        require_signature: bool,
    ) -> Result<Registry> {
        let (reg, _verified) =
            self.load_registry_file_with_meta(path, pubkey, require_signature)?;
        Ok(reg)
    }

    pub fn load_registry_file_with_meta(
        &self,
        path: &Path,
        pubkey: Option<&str>,
        require_signature: bool,
    ) -> Result<(Registry, bool)> {
        let len = fs::metadata(path)?.len();
        if len as usize > MAX_REGISTRY_BYTES {
            return Err(ArtelError::InvalidRegistry(format!(
                "registry exceeds {MAX_REGISTRY_BYTES} bytes ({len})"
            )));
        }
        let bytes = fs::read(path)?;
        if bytes.len() > MAX_REGISTRY_BYTES {
            return Err(ArtelError::InvalidRegistry(format!(
                "registry exceeds {MAX_REGISTRY_BYTES} bytes ({})",
                bytes.len()
            )));
        }

        let mut verified = false;
        if let Some(pk) = pubkey {
            let sig_path = PathBuf::from(format!("{}.sig", path.display()));
            if sig_path.exists() {
                let sig_text = fs::read_to_string(&sig_path)?;
                verify_registry_signature(&bytes, &sig_text, pk)?;
                verified = true;
            } else if require_signature {
                return Err(ArtelError::InvalidSignature(format!(
                    "missing signature file '{}'",
                    sig_path.display()
                )));
            }
        } else if require_signature {
            return Err(ArtelError::InvalidSignature(
                "signature required but no public key configured".to_string(),
            ));
        }

        let reg: Registry = serde_json::from_slice(&bytes)?;
        validate_registry(&reg)?;
        Ok((reg, verified))
    }

    /// Loads registry from HTTP(S) URL (updating `registry.cache.json`) or from
    /// a local directory / SMB share / file path (resolving relative artifact paths).
    pub async fn load_registry_from_source(&self, source: &str) -> Result<(Registry, String)> {
        let (reg, src, _verified) = self.load_registry_with_meta(source).await?;
        Ok((reg, src))
    }

    /// Same as `load_registry_from_source`, plus whether an Ed25519 `.sig` was verified.
    pub async fn load_registry_with_meta(&self, source: &str) -> Result<(Registry, String, bool)> {
        let trimmed = source.trim();
        if is_http_url(trimmed) {
            let normalized = reqwest::Url::parse(trimmed)
                .ok()
                .map(|mut u| {
                    u.set_query(None);
                    u.set_fragment(None);
                    u.to_string()
                })
                .unwrap_or_else(|| trimmed.to_string());
            let is_official = normalized.eq_ignore_ascii_case(DEFAULT_REGISTRY_URL)
                || normalized.eq_ignore_ascii_case(FALLBACK_REGISTRY_URL);
            let fetch_url = if is_official { normalized.as_str() } else { trimmed };
            let mut primary = self
                .fetch_registry_bytes_verified(fetch_url, DEFAULT_REGISTRY_PUBKEY, is_official)
                .await;
            if primary.is_err()
                && !matches!(primary, Err(ArtelError::InvalidSignature(_)))
                && normalized.eq_ignore_ascii_case(DEFAULT_REGISTRY_URL)
            {
                primary = self
                    .fetch_registry_bytes_verified(
                        FALLBACK_REGISTRY_URL,
                        DEFAULT_REGISTRY_PUBKEY,
                        true,
                    )
                    .await;
            }
            match primary {
                Ok((reg, raw_bytes, sig_opt)) => {
                    let verified = sig_opt.is_some();
                    let _ = fs::create_dir_all(&self.data_dir);
                    let tmp = self.data_dir.join("registry.cache.json.tmp");
                    if fs::write(&tmp, &raw_bytes).is_ok() {
                        let _ = fs::rename(tmp, self.registry_cache_path());
                    }
                    let sig_cache =
                        PathBuf::from(format!("{}.sig", self.registry_cache_path().display()));
                    if let Some(sig) = sig_opt {
                        let sig_tmp =
                            PathBuf::from(format!("{}.sig.tmp", self.registry_cache_path().display()));
                        if fs::write(&sig_tmp, sig).is_ok() {
                            let _ = fs::rename(sig_tmp, sig_cache);
                        }
                    } else {
                        // Safe: official/fallback URLs have require_signature=true and fail above
                        // before reaching cache write. Removing stale .sig here prevents offline
                        // fallback failures after switching from official to unsigned custom feeds.
                        let _ = fs::remove_file(sig_cache);
                    }
                    Ok((reg, "remote".to_string(), verified))
                }
                Err(err @ ArtelError::InvalidSignature(_)) => Err(err),
                Err(err) => {
                    let cache = self.registry_cache_path();
                    if cache.exists() {
                        let (reg, verified) = self.load_registry_file_with_meta(
                            &cache,
                            DEFAULT_REGISTRY_PUBKEY,
                            is_official,
                        )?;
                        Ok((reg, "cache".to_string(), verified))
                    } else {
                        Err(err)
                    }
                }
            }
        } else {
            let raw_path = if trimmed.starts_with("file://") {
                reqwest::Url::parse(trimmed)
                    .ok()
                    .and_then(|u| u.to_file_path().ok())
                    .unwrap_or_else(|| PathBuf::from(trimmed.strip_prefix("file:///").unwrap_or(trimmed)))
            } else {
                PathBuf::from(trimmed)
            };
            let (base_dir, reg_path) = if raw_path.is_dir() {
                (raw_path.clone(), raw_path.join("registry.json"))
            } else {
                let parent = raw_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                (parent, raw_path)
            };
            let (mut reg, verified) =
                self.load_registry_file_with_meta(&reg_path, DEFAULT_REGISTRY_PUBKEY, false)?;
            for app in &mut reg.apps {
                for ver in &mut app.versions {
                    for art in &mut ver.artifacts {
                        if !is_http_url(&art.url) && !Path::new(&art.url).is_absolute() {
                            art.url = base_dir.join(&art.url).to_string_lossy().to_string();
                        }
                    }
                }
            }
            Ok((reg, "local-mirror".to_string(), verified))
        }
    }

    /// Downloads (or copies) selected registry artifacts into `<dest_dir>/artifacts/...`,
    /// computes SHA-256 digests, and atomically writes `<dest_dir>/registry.json`.
    pub async fn export_mirror<F>(
        &self,
        registry: &Registry,
        dest_dir: &Path,
        latest_only: bool,
        current_os_only: bool,
        on_progress: F,
    ) -> Result<MirrorReport>
    where
        F: FnMut(String, u64, u64) + Send,
    {
        self.export_mirror_cancellable(
            registry,
            dest_dir,
            latest_only,
            current_os_only,
            None,
            on_progress,
        )
        .await
    }

    /// Same as `export_mirror`, but stages downloads locally (much faster for SMB),
    /// reuses cached SHA-256 values for unchanged existing files, runs blocking I/O
    /// on `spawn_blocking`, and supports cooperative cancellation.
    pub async fn export_mirror_cancellable<F>(
        &self,
        registry: &Registry,
        dest_dir: &Path,
        latest_only: bool,
        current_os_only: bool,
        cancel: Option<Arc<AtomicBool>>,
        mut on_progress: F,
    ) -> Result<MirrorReport>
    where
        F: FnMut(String, u64, u64) + Send,
    {
        let check_cancel = |c: &Option<Arc<AtomicBool>>| -> Result<()> {
            if c.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                Err(ArtelError::Cancelled)
            } else {
                Ok(())
            }
        };

        let local_staging = self.staging_dir().join("mirror");
        fs::create_dir_all(&local_staging)?;

        // Reuse SHA-256 hashes from existing manifest so SMB exports don't re-read old archives.
        let mut existing_hashes: BTreeMap<(String, u64), String> = BTreeMap::new();
        let manifest_path = dest_dir.join("registry.json");
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            if let Ok(prev) = serde_json::from_str::<Registry>(&raw) {
                for a in prev.apps {
                    for v in a.versions {
                        for ar in v.artifacts {
                            if let Some(sha) = ar.sha256 {
                                existing_hashes.insert((ar.url, ar.size), sha);
                            }
                        }
                    }
                }
            }
        }

        // Pre-count total artifacts so UI can display [i/N] progress clearly
        let mut total_count = 0usize;
        for app in &registry.apps {
            let take_n = if latest_only { 1 } else { app.versions.len() };
            for ver in app.versions.iter().take(take_n) {
                for art in &ver.artifacts {
                    if !current_os_only
                        || (art.os == current_os() && art.arch == current_arch())
                        || (art.os == "any" && art.arch == "any")
                    {
                        total_count += 1;
                    }
                }
            }
        }

        let mut mirrored_apps: Vec<AppEntry> = Vec::with_capacity(registry.apps.len());
        struct MirrorJob {
            app_idx: usize,
            ver_idx: usize,
            art_idx: usize,
            idx: usize,
            app_id: String,
            ver_str: String,
            art: Artifact,
        }
        let mut jobs: Vec<MirrorJob> = Vec::new();
        let mut next_idx = 0usize;

        for (app_idx, app) in registry.apps.iter().enumerate() {
            let mut mirrored_versions = Vec::with_capacity(app.versions.len());
            for (ver_idx, ver) in app.versions.iter().enumerate() {
                mirrored_versions.push(VersionEntry {
                    version: ver.version.clone(),
                    released_at: ver.released_at.clone(),
                    notes: ver.notes.clone(),
                    artifacts: Vec::new(),
                });
                if latest_only && ver_idx > 0 {
                    continue;
                }
                for (art_idx, art) in ver.artifacts.iter().enumerate() {
                    if current_os_only
                        && !(art.os == current_os() && art.arch == current_arch())
                        && !(art.os == "any" && art.arch == "any")
                    {
                        continue;
                    }
                    next_idx += 1;
                    jobs.push(MirrorJob {
                        app_idx,
                        ver_idx,
                        art_idx,
                        idx: next_idx,
                        app_id: app.id.clone(),
                        ver_str: ver.version.clone(),
                        art: art.clone(),
                    });
                }
            }
            mirrored_apps.push(AppEntry {
                id: app.id.clone(),
                name: app.name.clone(),
                tagline: app.tagline.clone(),
                description: app.description.clone(),
                features: app.features.clone(),
                screenshots: app.screenshots.clone(),
                repo: app.repo.clone(),
                runtime: app.runtime.clone(),
                preserve_files: app.preserve_files.clone(),
                default_args: app.default_args.clone(),
                health_url: app.health_url.clone(),
                icon: app.icon.clone(),
                versions: mirrored_versions,
            });
        }

        const MIRROR_CONCURRENCY: usize = 2;
        let sem = Arc::new(tokio::sync::Semaphore::new(MIRROR_CONCURRENCY));
        let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<(String, u64, u64)>();
        let existing_hashes_arc = Arc::new(existing_hashes);
        let completed_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let active_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let total_expected_bytes: u64 = jobs.iter().map(|j| j.art.size).sum();
        let job_bytes = Arc::new(std::sync::Mutex::new(vec![0u64; jobs.len()]));
        let mut join_set = tokio::task::JoinSet::new();

        for (slot_idx, job) in jobs.into_iter().enumerate() {
            let core_clone = LauncherCore {
                data_dir: self.data_dir.clone(),
                apps_dir_override: self.apps_dir_override.clone(),
                http: self.http.clone(),
            };
            let sem = sem.clone();
            let prog_tx = prog_tx.clone();
            let existing_hashes = existing_hashes_arc.clone();
            let completed_count = completed_count.clone();
            let active_count = active_count.clone();
            let job_bytes = job_bytes.clone();
            let cancel = cancel.clone();
            let dest_dir = dest_dir.to_path_buf();
            let local_staging = local_staging.clone();

            join_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (
                        job.app_idx,
                        job.ver_idx,
                        job.art_idx,
                        job.app_id,
                        job.ver_str,
                        Err(ArtelError::Cancelled),
                    );
                };
                if let Err(err) = check_cancel(&cancel) {
                    return (job.app_idx, job.ver_idx, job.art_idx, job.app_id, job.ver_str, Err(err));
                }
                active_count.fetch_add(1, Ordering::Relaxed);

                let filename =
                    artifact_filename(&job.art.url, &job.app_id, &job.ver_str, &job.art.kind);
                let rel_path = format!("artifacts/{}/{}/{}", job.app_id, job.ver_str, filename)
                    .replace('\\', "/");
                let final_path = dest_dir.join(&rel_path);
                let stage_path = local_staging.join(format!(
                    "{}-{}-{}-{}-{}-{}",
                    job.idx, job.art.os, job.art.arch, job.app_id, job.ver_str, filename
                ));

                let res: Result<Artifact> = async {
                    let existing_verified = if final_path.exists() {
                        let existing_size = fs::metadata(&final_path)?.len();
                        let size_ok = job.art.size == 0 || existing_size == job.art.size;
                        if size_ok {
                            let (sha, was_cached) = if let Some(cached) =
                                existing_hashes.get(&(rel_path.clone(), existing_size))
                            {
                                (cached.clone(), true)
                            } else {
                                let _ = prog_tx.send((
                                    format!(
                                        "[{}/{}] Hashing {} {}",
                                        job.idx, total_count, job.app_id, job.ver_str
                                    ),
                                    0,
                                    existing_size,
                                ));
                                let fp = final_path.clone();
                                let h = tokio::task::spawn_blocking(move || sha256_file(&fp))
                                    .await
                                    .map_err(|e| ArtelError::Io(io::Error::other(e)))??;
                                (h, false)
                            };
                            let sha_ok = match &job.art.sha256 {
                                Some(expected) => sha.eq_ignore_ascii_case(expected),
                                None => true,
                            };
                            if sha_ok {
                                Some((existing_size, sha))
                            } else if was_cached {
                                let fp = final_path.clone();
                                let actual_sha =
                                    tokio::task::spawn_blocking(move || sha256_file(&fp))
                                        .await
                                        .map_err(|e| ArtelError::Io(io::Error::other(e)))??;
                                match &job.art.sha256 {
                                    Some(expected)
                                        if actual_sha.eq_ignore_ascii_case(expected) =>
                                    {
                                        Some((existing_size, actual_sha))
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let (size_now, sha256) = if let Some(ok) = existing_verified {
                        ok
                    } else {
                        let ptx = prog_tx.clone();
                        let jb = job_bytes.clone();
                        let cc = completed_count.clone();
                        let ac = active_count.clone();
                        let dl_res = core_clone
                            .download_file_cancellable(
                                &job.art.url,
                                &stage_path,
                                job.art.size,
                                cancel.as_deref(),
                                &mut |done, _total| {
                                    let sum = if let Ok(mut v) = jb.lock() {
                                        if slot_idx < v.len() {
                                            v[slot_idx] = done;
                                        }
                                        v.iter().sum::<u64>()
                                    } else {
                                        done
                                    };
                                    let d = cc.load(Ordering::Relaxed);
                                    let a = ac.load(Ordering::Relaxed);
                                    let agg_label = format!("{d}/{total_count} done · {a} active");
                                    let _ = ptx.send((agg_label, sum, total_expected_bytes));
                                },
                            )
                            .await;
                        if let Err(err) = dl_res {
                            let _ = fs::remove_file(&stage_path);
                            return Err(err);
                        }
                        check_cancel(&cancel)?;

                        let sp_hash = stage_path.clone();
                        let sha = tokio::task::spawn_blocking(move || sha256_file(&sp_hash))
                            .await
                            .map_err(|e| ArtelError::Io(io::Error::other(e)))??;
                        let sz = fs::metadata(&stage_path)?.len();
                        if job.art.size > 0 && sz != job.art.size {
                            let _ = fs::remove_file(&stage_path);
                            return Err(ArtelError::InvalidRegistry(format!(
                                "size mismatch for {} {}: expected {}, got {}",
                                job.app_id, job.ver_str, job.art.size, sz
                            )));
                        }
                        if let Some(expected) = &job.art.sha256 {
                            if !sha.eq_ignore_ascii_case(expected) {
                                let _ = fs::remove_file(&stage_path);
                                return Err(ArtelError::ChecksumMismatch {
                                    expected: expected.clone(),
                                    actual: sha,
                                });
                            }
                        }

                        if let Some(parent) = final_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        let tmp_dest = PathBuf::from(format!("{}.tmp", final_path.display()));
                        let sp_copy = stage_path.clone();
                        let td_copy = tmp_dest.clone();
                        let cancel_copy = cancel.clone();
                        let copy_res = tokio::task::spawn_blocking(move || {
                            copy_file_cancelable(&sp_copy, &td_copy, cancel_copy.as_deref())
                        })
                        .await
                        .map_err(|e| ArtelError::Io(io::Error::other(e)))?;
                        if let Err(err) = copy_res {
                            let _ = fs::remove_file(&tmp_dest);
                            let _ = fs::remove_file(&stage_path);
                            return Err(err);
                        }
                        if final_path.exists() {
                            let bak = PathBuf::from(format!("{}.bak", final_path.display()));
                            let _ = fs::remove_file(&bak);
                            if let Err(err) = fs::rename(&final_path, &bak) {
                                let _ = fs::remove_file(&tmp_dest);
                                let _ = fs::remove_file(&stage_path);
                                return Err(err.into());
                            }
                            if let Err(err) = fs::rename(&tmp_dest, &final_path) {
                                let _ = fs::rename(&bak, &final_path);
                                let _ = fs::remove_file(&tmp_dest);
                                let _ = fs::remove_file(&stage_path);
                                return Err(err.into());
                            }
                            let _ = fs::remove_file(&bak);
                        } else if let Err(err) = fs::rename(&tmp_dest, &final_path) {
                            let _ = fs::remove_file(&tmp_dest);
                            let _ = fs::remove_file(&stage_path);
                            return Err(err.into());
                        }
                        let _ = fs::remove_file(&stage_path);
                        (sz, sha)
                    };

                    let done_n = completed_count.fetch_add(1, Ordering::Relaxed) + 1;
                    let sum = if let Ok(mut v) = job_bytes.lock() {
                        if slot_idx < v.len() {
                            v[slot_idx] = size_now;
                        }
                        v.iter().sum::<u64>()
                    } else {
                        size_now
                    };
                    let act = active_count.load(Ordering::Relaxed).saturating_sub(1);
                    let _ = prog_tx.send((
                        format!("{done_n}/{total_count} done · {act} active"),
                        sum,
                        total_expected_bytes,
                    ));

                    Ok(Artifact {
                        os: job.art.os,
                        arch: job.art.arch,
                        kind: job.art.kind,
                        url: rel_path,
                        sha256: Some(sha256),
                        size: size_now,
                        entry: job.art.entry,
                    })
                }
                .await;

                active_count.fetch_sub(1, Ordering::Relaxed);
                (job.app_idx, job.ver_idx, job.art_idx, job.app_id, job.ver_str, res)
            });
        }
        drop(prog_tx);

        let mut artifacts_exported = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let mut placed: Vec<(usize, usize, usize, Artifact)> = Vec::new();

        while !join_set.is_empty() {
            while let Ok((label, done, total)) = prog_rx.try_recv() {
                on_progress(label, done, total);
            }
            match tokio::time::timeout(Duration::from_millis(150), join_set.join_next()).await {
                Ok(Some(Ok((app_idx, ver_idx, art_idx, app_id, ver_str, res)))) => match res {
                    Ok(art) => {
                        artifacts_exported += 1;
                        placed.push((app_idx, ver_idx, art_idx, art));
                    }
                    Err(ArtelError::Cancelled) => {
                        join_set.abort_all();
                        let _ = fs::remove_dir_all(&local_staging);
                        return Err(ArtelError::Cancelled);
                    }
                    Err(err) => {
                        failed.push(format!("{app_id} {ver_str}: {err}"));
                    }
                },
                Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_) => {}
            }
        }
        while let Ok((label, done, total)) = prog_rx.try_recv() {
            on_progress(label, done, total);
        }

        placed.sort_by_key(|(a, v, i, _)| (*a, *v, *i));
        for (app_idx, ver_idx, _art_idx, art) in placed {
            mirrored_apps[app_idx].versions[ver_idx].artifacts.push(art);
        }

        if let Err(err) = check_cancel(&cancel) {
            let _ = fs::remove_dir_all(&local_staging);
            return Err(err);
        }
        let launcher_exported = match self
            .export_launcher_mirror_cancellable(
                DEFAULT_LAUNCHER_UPDATE_URL,
                dest_dir,
                current_os_only,
                cancel.as_deref(),
                &mut on_progress,
            )
            .await
        {
            Ok(v) => v,
            Err(ArtelError::Cancelled) => {
                let _ = fs::remove_dir_all(&local_staging);
                return Err(ArtelError::Cancelled);
            }
            Err(err) => {
                failed.push(format!("launcher: {err}"));
                false
            }
        };

        let _ = fs::remove_dir_all(&local_staging);

        if artifacts_exported > 0 || failed.is_empty() || !manifest_path.exists() {
            fs::create_dir_all(dest_dir)?;
            let mirrored_registry = Registry {
                schema_version: registry.schema_version,
                generated_at: registry.generated_at.clone(),
                apps: mirrored_apps,
            };
            let tmp_manifest = dest_dir.join("registry.json.tmp");
            fs::write(&tmp_manifest, serde_json::to_vec_pretty(&mirrored_registry)?)?;
            fs::rename(tmp_manifest, &manifest_path)?;
        }

        Ok(MirrorReport {
            apps_exported: registry.apps.len(),
            artifacts_exported,
            launcher_exported,
            manifest_path: manifest_path.to_string_lossy().to_string(),
            failed,
        })
    }

    /// Mirrors Tauri updater `latest.json` and signed installer payloads into `<dest_dir>/launcher/`.
    /// Preserves cryptographic signatures byte-for-byte.
    pub async fn export_launcher_mirror<F>(
        &self,
        latest_json_url: &str,
        dest_dir: &Path,
        on_progress: &mut F,
    ) -> Result<bool>
    where
        F: FnMut(String, u64, u64) + Send,
    {
        self.export_launcher_mirror_cancellable(latest_json_url, dest_dir, false, None, on_progress)
            .await
    }

    pub async fn export_launcher_mirror_cancellable<F>(
        &self,
        latest_json_url: &str,
        dest_dir: &Path,
        current_os_only: bool,
        cancel: Option<&AtomicBool>,
        on_progress: &mut F,
    ) -> Result<bool>
    where
        F: FnMut(String, u64, u64) + Send,
    {
        let mut json: serde_json::Value = self
            .http
            .get(latest_json_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let version_dir_name = json
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| is_safe_version(s))
            .map(String::from);

        let launcher_dir = dest_dir.join("launcher");
        let target_dir = match &version_dir_name {
            Some(ver) => launcher_dir.join(ver),
            None => launcher_dir.clone(),
        };
        let local_staging = self.staging_dir().join("mirror");
        fs::create_dir_all(&target_dir)?;
        fs::create_dir_all(&local_staging)?;

        let mut downloaded_any = false;
        let mut dropped_keys = Vec::new();
        if let Some(platforms) = json.get_mut("platforms").and_then(|v| v.as_object_mut()) {
            for (platform_key, entry) in platforms.iter_mut() {
                if current_os_only && !platform_matches_current(platform_key) {
                    dropped_keys.push(platform_key.clone());
                    continue;
                }
                if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(ArtelError::Cancelled);
                }
                let Some(url_str) = entry.get("url").and_then(|v| v.as_str()).map(String::from)
                else {
                    continue;
                };
                let raw_name = url_str
                    .split(['?', '#'])
                    .next()
                    .unwrap_or("")
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or("");
                let filename = if !raw_name.is_empty()
                    && raw_name != "."
                    && !raw_name.contains("..")
                    && !raw_name.contains(':')
                    && !raw_name.contains('\0')
                {
                    raw_name.to_string()
                } else {
                    format!(
                        "{}.bin",
                        platform_key
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .collect::<String>()
                    )
                };
                let final_path = target_dir.join(&filename);
                if !final_path.exists() {
                    let stage_path = local_staging.join(format!("launcher-{filename}"));
                    let label = format!("launcher {platform_key}");
                    self.download_file_cancellable(
                        &url_str,
                        &stage_path,
                        0,
                        cancel,
                        &mut |done, total| {
                            on_progress(label.clone(), done, total);
                        },
                    )
                    .await?;
                    let tmp_dest = PathBuf::from(format!("{}.tmp", final_path.display()));
                    fs::copy(&stage_path, &tmp_dest)?;
                    if final_path.exists() {
                        let bak = PathBuf::from(format!("{}.bak", final_path.display()));
                        let _ = fs::remove_file(&bak);
                        if let Err(err) = fs::rename(&final_path, &bak) {
                            let _ = fs::remove_file(&tmp_dest);
                            let _ = fs::remove_file(&stage_path);
                            return Err(err.into());
                        }
                        if let Err(err) = fs::rename(&tmp_dest, &final_path) {
                            let _ = fs::rename(&bak, &final_path);
                            let _ = fs::remove_file(&tmp_dest);
                            let _ = fs::remove_file(&stage_path);
                            return Err(err.into());
                        }
                        let _ = fs::remove_file(&bak);
                    } else if let Err(err) = fs::rename(&tmp_dest, &final_path) {
                        let _ = fs::remove_file(&tmp_dest);
                        let _ = fs::remove_file(&stage_path);
                        return Err(err.into());
                    }
                    let _ = fs::remove_file(&stage_path);
                    downloaded_any = true;
                }
                let rel_url = match &version_dir_name {
                    Some(ver) => format!("launcher/{ver}/{filename}"),
                    None => format!("launcher/{filename}"),
                };
                entry["url"] = serde_json::Value::String(rel_url);
            }
            for k in dropped_keys {
                platforms.remove(&k);
            }
        }

        let out_path = launcher_dir.join("latest.json");
        let has_platforms = json
            .get("platforms")
            .and_then(|v| v.as_object())
            .is_some_and(|p| !p.is_empty());
        if has_platforms && (downloaded_any || !out_path.exists()) {
            let tmp = launcher_dir.join("latest.json.tmp");
            fs::write(&tmp, serde_json::to_vec_pretty(&json)?)?;
            fs::rename(tmp, out_path)?;
        }
        Ok(downloaded_any || has_platforms)
    }

    pub fn is_pid_running(pid: u32) -> bool {
        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), false);
        sys.process(target).is_some()
    }

    pub fn is_installed_app_running(installed: &InstalledApp) -> bool {
        let Some(pid) = installed.pid else {
            return false;
        };
        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), true);
        let Some(proc_) = sys.process(target) else {
            return false;
        };
        if let Some(expected_start) = installed.pid_start_time {
            if proc_.start_time() != expected_start {
                return false;
            }
        }
        if let Some(expected_exe) = &installed.pid_exe {
            let actual = proc_.name().to_string_lossy();
            if !actual.eq_ignore_ascii_case(expected_exe) {
                return false;
            }
        }
        true
    }

    fn process_identity(pid: u32) -> (Option<u64>, Option<String>) {
        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), true);
        match sys.process(target) {
            Some(p) => (
                Some(p.start_time()),
                Some(p.name().to_string_lossy().to_string()),
            ),
            None => (None, None),
        }
    }

    /// Side-by-side install: downloads to staging, verifies SHA-256, extracts to
    /// `apps/<id>/<version>/`, copies `preserve_files` from previous version, and
    /// updates `current_version` without overwriting a running binary.
    pub async fn install_version(&self, app: &AppEntry, version_str: &str) -> Result<InstalledApp> {
        self.install_version_with_progress(app, version_str, |_, _| {})
            .await
    }

    pub async fn install_version_with_progress<F>(
        &self,
        app: &AppEntry,
        version_str: &str,
        on_progress: F,
    ) -> Result<InstalledApp>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.install_version_cancellable(app, version_str, None, on_progress)
            .await
    }

    pub async fn install_version_cancellable<F>(
        &self,
        app: &AppEntry,
        version_str: &str,
        cancel: Option<&AtomicBool>,
        mut on_progress: F,
    ) -> Result<InstalledApp>
    where
        F: FnMut(u64, u64) + Send,
    {
        let version = app
            .versions
            .iter()
            .find(|v| v.version == version_str)
            .ok_or_else(|| ArtelError::VersionNotFound(app.id.clone(), version_str.to_string()))?;

        let artifact = select_artifact(&app.id, version)?;
        let staging = self.staging_dir();
        fs::create_dir_all(&staging)?;

        let archive_path = staging.join(format!("{}-{}.download", app.id, version.version));
        if let Err(err) = self
            .download_file_cancellable(
                &artifact.url,
                &archive_path,
                artifact.size,
                cancel,
                &mut on_progress,
            )
            .await
        {
            let _ = fs::remove_file(&archive_path);
            return Err(err);
        }

        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            let _ = fs::remove_file(&archive_path);
            return Err(ArtelError::Cancelled);
        }

        if artifact.size > 0 {
            let actual_size = fs::metadata(&archive_path)?.len();
            if actual_size != artifact.size {
                let _ = fs::remove_file(&archive_path);
                return Err(ArtelError::InvalidRegistry(format!(
                    "size mismatch for {} {}: expected {}, got {}",
                    app.id, version.version, artifact.size, actual_size
                )));
            }
        }

        if let Some(expected) = &artifact.sha256 {
            let actual = sha256_file(&archive_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                let _ = fs::remove_file(&archive_path);
                return Err(ArtelError::ChecksumMismatch {
                    expected: expected.clone(),
                    actual,
                });
            }
        }

        let target_dir = self.version_dir(&app.id, &version.version);
        let stage_dir = self.apps_dir().join(&app.id).join(format!(
            ".{}.staging-{}",
            version.version,
            std::process::id()
        ));
        if stage_dir.exists() {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        fs::create_dir_all(&stage_dir)?;

        if let Err(err) = extract_artifact(&archive_path, &stage_dir, &artifact.kind, &artifact.entry) {
            let _ = fs::remove_dir_all(&stage_dir);
            let _ = fs::remove_file(&archive_path);
            let app_root = self.apps_dir().join(&app.id);
            if app_root.exists() && fs::read_dir(&app_root).is_ok_and(|mut it| it.next().is_none()) {
                let _ = fs::remove_dir(&app_root);
            }
            return Err(err);
        }
        let _ = fs::remove_file(&archive_path);

        let mut state = self.load_state()?;
        if let Some(prev) = state.apps.get(&app.id) {
            let prev_dir = self.effective_app_dir(prev);
            if let Err(err) = copy_preserved_files(&prev_dir, &stage_dir, &app.preserve_files) {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(err);
            }
        }

        // Atomic swap into target_dir with .bak rollback on failure
        if target_dir.exists() {
            let bak_dir = self.apps_dir().join(&app.id).join(format!(
                ".{}.bak-{}",
                version.version,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&bak_dir);
            if let Err(err) = fs::rename(&target_dir, &bak_dir) {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(err.into());
            }
            if let Err(err) = fs::rename(&stage_dir, &target_dir) {
                let _ = fs::rename(&bak_dir, &target_dir);
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(err.into());
            }
            let _ = fs::remove_dir_all(&bak_dir);
        } else if let Err(err) = fs::rename(&stage_dir, &target_dir) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err.into());
        }

        let entry = state
            .apps
            .entry(app.id.clone())
            .or_insert_with(|| InstalledApp {
                id: app.id.clone(),
                current_version: version.version.clone(),
                installed_versions: Vec::new(),
                entry: artifact.entry.clone(),
                version_entries: BTreeMap::new(),
                launch_args: String::new(),
                pid: None,
                pid_start_time: None,
                pid_exe: None,
                custom_dir: None,
            });

        entry.current_version = version.version.clone();
        entry.entry = artifact.entry.clone();
        entry.custom_dir = None;
        entry
            .version_entries
            .insert(version.version.clone(), artifact.entry.clone());
        if !entry.installed_versions.contains(&version.version) {
            entry.installed_versions.push(version.version.clone());
        }

        let result = entry.clone();
        self.save_state(&state)?;
        Ok(result)
    }

    pub fn effective_app_dir(&self, installed: &InstalledApp) -> PathBuf {
        if let Some(custom) = installed.custom_dir.as_deref().filter(|s| !s.is_empty()) {
            PathBuf::from(custom)
        } else {
            self.version_dir(&installed.id, &installed.current_version)
        }
    }

    /// Links a manually installed app (file path to exe/jar, or directory containing it)
    /// so the launcher can start, stop, open UI, and migrate `preserve_files` on update.
    pub fn link_existing_app(
        &self,
        app_id: &str,
        raw_path: &str,
        version_hint: Option<&str>,
        entry_hint: Option<&str>,
    ) -> Result<InstalledApp> {
        if !is_safe_id(app_id) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe app id '{app_id}'"
            )));
        }
        let cleaned = raw_path.trim().trim_matches('"').trim();
        if cleaned.is_empty() {
            return Err(ArtelError::InvalidRegistry(
                "Path is required".to_string(),
            ));
        }
        let input = PathBuf::from(cleaned);
        let meta = fs::symlink_metadata(&input).map_err(|e| {
            ArtelError::InvalidRegistry(format!("Path not accessible '{cleaned}': {e}"))
        })?;
        if meta.file_type().is_symlink() {
            return Err(ArtelError::InvalidRegistry(
                "Symlinks are not allowed when linking an existing app".to_string(),
            ));
        }
        let (dir_path, rel_entry) = if meta.is_file() {
            let parent = input
                .parent()
                .ok_or_else(|| ArtelError::InvalidRegistry("Invalid file path".to_string()))?;
            let fname = input
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ArtelError::InvalidRegistry("Invalid file name".to_string()))?;
            let ext = input
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            #[cfg(windows)]
            if !matches!(ext.as_str(), "exe" | "jar" | "bat" | "cmd") {
                return Err(ArtelError::InvalidRegistry(format!(
                    "Expected .exe or .jar file, got '{fname}'"
                )));
            }
            #[cfg(not(windows))]
            let _ = ext;
            (fs::canonicalize(parent)?, fname.to_string())
        } else if meta.is_dir() {
            let canon_dir = fs::canonicalize(&input)?;
            let mut found = None;
            if let Some(hint) = entry_hint.filter(|h| is_safe_rel_path(h)) {
                let candidate = canon_dir.join(hint);
                if candidate.is_file() {
                    found = Some(hint.to_string());
                } else if let Some(base) = Path::new(hint).file_name().and_then(|n| n.to_str()) {
                    if canon_dir.join(base).is_file() {
                        found = Some(base.to_string());
                    }
                }
            }
            let rel = found.ok_or_else(|| {
                ArtelError::InvalidRegistry(
                    "Could not find executable inside folder; select the .exe or .jar file directly"
                        .to_string(),
                )
            })?;
            (canon_dir, rel)
        } else {
            return Err(ArtelError::InvalidRegistry(
                "Path must be a file or directory".to_string(),
            ));
        };

        if !is_safe_rel_path(&rel_entry) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe entry '{rel_entry}'"
            )));
        }

        let ver = version_hint
            .map(str::trim)
            .filter(|v| !v.is_empty() && is_safe_version(v))
            .map(String::from)
            .or_else(|| infer_version_from_text(&rel_entry))
            .or_else(|| {
                dir_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(infer_version_from_text)
            })
            .unwrap_or_else(|| "manual".to_string());

        let mut state = self.load_state()?;
        let mut version_entries = BTreeMap::new();
        version_entries.insert(ver.clone(), rel_entry.clone());
        let installed = InstalledApp {
            id: app_id.to_string(),
            current_version: ver.clone(),
            installed_versions: vec![ver],
            entry: rel_entry,
            version_entries,
            launch_args: String::new(),
            pid: None,
            pid_start_time: None,
            pid_exe: None,
            custom_dir: Some(dir_path.to_string_lossy().to_string()),
        };
        state.apps.insert(app_id.to_string(), installed.clone());
        self.save_state(&state)?;
        Ok(installed)
    }

    pub fn launch_app(&self, app_id: &str, default_args: &[String]) -> Result<u32> {
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;

        if Self::is_installed_app_running(installed) {
            if let Some(pid) = installed.pid {
                return Ok(pid);
            }
        }

        if !is_safe_version(&installed.current_version) || !is_safe_rel_path(&installed.entry) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe state entry/version for '{app_id}'"
            )));
        }
        let dir = self.effective_app_dir(installed);
        let exe = dir.join(&installed.entry);

        let mut cmd = if exe.extension().and_then(|e| e.to_str()) == Some("jar") {
            let mut c = Command::new("java");
            c.arg("-jar").arg(&exe);
            c
        } else {
            Command::new(&exe)
        };

        cmd.current_dir(exe.parent().unwrap_or(&dir))
            .args(default_args)
            .args(split_args(&installed.launch_args))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd.spawn()?;
        let pid = child.id();
        let (start_time, exe_name) = Self::process_identity(pid);
        installed.pid = Some(pid);
        installed.pid_start_time = start_time;
        installed.pid_exe = exe_name;
        self.save_state(&state)?;
        Ok(pid)
    }

    /// Graceful stop with timeout, then force kill if process stays alive.
    pub fn stop_app(&self, app_id: &str, timeout: Duration) -> Result<bool> {
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;

        let Some(pid) = installed.pid else {
            return Ok(false);
        };

        if !Self::is_installed_app_running(installed) {
            installed.pid = None;
            installed.pid_start_time = None;
            installed.pid_exe = None;
            self.save_state(&state)?;
            return Ok(false);
        }

        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), false);

        if let Some(_proc) = sys.process(target) {
            #[cfg(unix)]
            let _ = _proc.kill_with(sysinfo::Signal::Term);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let graceful = Command::new("taskkill")
                    .args(["/T", "/PID", &pid.to_string()])
                    .creation_flags(0x08000000)
                    .status();
                let needs_force = match graceful {
                    Ok(s) => !s.success(),
                    Err(_) => true,
                };
                if needs_force {
                    let _ = Command::new("taskkill")
                        .args(["/T", "/F", "/PID", &pid.to_string()])
                        .creation_flags(0x08000000)
                        .status();
                }
            }

            let deadline = std::time::Instant::now() + timeout;
            while std::time::Instant::now() < deadline {
                if !Self::is_installed_app_running(installed) {
                    installed.pid = None;
                    installed.pid_start_time = None;
                    installed.pid_exe = None;
                    self.save_state(&state)?;
                    return Ok(true);
                }
                std::thread::sleep(Duration::from_millis(250));
            }

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill")
                    .args(["/T", "/F", "/PID", &pid.to_string()])
                    .creation_flags(0x08000000)
                    .status();
            }
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), true);
            if let Some(still_alive) = sys.process(target) {
                let _ = still_alive.kill();
            }
        }

        installed.pid = None;
        installed.pid_start_time = None;
        installed.pid_exe = None;
        self.save_state(&state)?;
        Ok(true)
    }

    pub fn uninstall_app(&self, app_id: &str) -> Result<()> {
        self.uninstall_app_with_options(app_id, None, false)
    }

    pub fn uninstall_app_with_options(
        &self,
        app_id: &str,
        app_name: Option<&str>,
        remove_user_data: bool,
    ) -> Result<()> {
        if !is_safe_id(app_id) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe app id '{app_id}'"
            )));
        }
        let mut state = self.load_state()?;
        if let Some(installed) = state.apps.get(app_id) {
            if Self::is_installed_app_running(installed) {
                if let Some(pid) = installed.pid {
                    return Err(ArtelError::AppRunning(app_id.to_string(), pid));
                }
            }
        }

        let is_linked = state
            .apps
            .get(app_id)
            .is_some_and(|inst| inst.custom_dir.is_some());
        if !is_linked {
            let dir = self.apps_dir().join(app_id);
            if dir.exists() {
                let mut last_err = None;
                for _ in 0..8 {
                    match fs::remove_dir_all(&dir) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            std::thread::sleep(Duration::from_millis(300));
                        }
                    }
                }
                if let Some(err) = last_err {
                    return Err(err.into());
                }
            }
            if remove_user_data {
                let display = app_name.unwrap_or(app_id);
                for data_dir in app_user_data_dirs(app_id, display) {
                    if data_dir.exists() {
                        let _ = fs::remove_dir_all(&data_dir);
                    }
                }
            }
        }
        state.apps.remove(app_id);
        self.save_state(&state)?;
        Ok(())
    }

    pub fn switch_app_version(&self, app_id: &str, version: &str) -> Result<InstalledApp> {
        if !is_safe_id(app_id) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe app id '{app_id}'"
            )));
        }
        if !is_safe_version(version) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe version '{version}'"
            )));
        }
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;
        if Self::is_installed_app_running(installed) {
            if let Some(pid) = installed.pid {
                return Err(ArtelError::AppRunning(app_id.to_string(), pid));
            }
        }
        if !installed.installed_versions.iter().any(|v| v == version)
            || !self.version_dir(app_id, version).exists()
        {
            return Err(ArtelError::VersionNotFound(
                app_id.to_string(),
                version.to_string(),
            ));
        }
        installed.current_version = version.to_string();
        installed.custom_dir = None;
        if let Some(ver_entry) = installed.version_entries.get(version) {
            installed.entry = ver_entry.clone();
        }
        let out = installed.clone();
        self.save_state(&state)?;
        Ok(out)
    }

    pub fn remove_app_version(&self, app_id: &str, version: &str) -> Result<InstalledApp> {
        if !is_safe_id(app_id) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe app id '{app_id}'"
            )));
        }
        if !is_safe_version(version) {
            return Err(ArtelError::InvalidRegistry(format!(
                "unsafe version '{version}'"
            )));
        }
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;
        if installed.current_version == version {
            return Err(ArtelError::InvalidRegistry(format!(
                "Cannot remove active version {version}; switch version or uninstall app"
            )));
        }
        if !installed.installed_versions.iter().any(|v| v == version) {
            return Err(ArtelError::VersionNotFound(
                app_id.to_string(),
                version.to_string(),
            ));
        }
        let dir = self.version_dir(app_id, version);
        if dir.exists() {
            let mut last_err = None;
            for _ in 0..6 {
                match fs::remove_dir_all(&dir) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err.into());
            }
        }
        installed.installed_versions.retain(|v| v != version);
        installed.version_entries.remove(version);
        let out = installed.clone();
        self.save_state(&state)?;
        Ok(out)
    }

    pub fn set_launch_args(&self, app_id: &str, args: String) -> Result<()> {
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;
        installed.launch_args = args;
        self.save_state(&state)?;
        Ok(())
    }

    pub fn storage_info(&self) -> Result<StorageInfo> {
        let apps_dir = self.apps_dir();
        let staging_dir = self.staging_dir();
        let staging_bytes = dir_size(&staging_dir);
        let mut apps = Vec::new();
        let mut total_apps_bytes = 0u64;

        if apps_dir.exists() {
            for entry in fs::read_dir(&apps_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let id = entry.file_name().to_string_lossy().to_string();
                let size_bytes = dir_size(&path);
                let versions = fs::read_dir(&path)
                    .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).count())
                    .unwrap_or(0);
                total_apps_bytes += size_bytes;
                apps.push(AppStorageEntry {
                    id,
                    size_bytes,
                    versions,
                });
            }
        }
        apps.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

        Ok(StorageInfo {
            data_dir: self.data_dir.to_string_lossy().to_string(),
            apps_dir: apps_dir.to_string_lossy().to_string(),
            staging_dir: staging_dir.to_string_lossy().to_string(),
            config_path: self.config_path().to_string_lossy().to_string(),
            cache_path: self.registry_cache_path().to_string_lossy().to_string(),
            staging_bytes,
            total_apps_bytes,
            apps,
        })
    }

    pub fn clear_staging(&self) -> Result<u64> {
        let staging = self.staging_dir();
        if !staging.exists() {
            return Ok(0);
        }
        let freed = dir_size(&staging);
        fs::remove_dir_all(&staging)?;
        fs::create_dir_all(&staging)?;
        Ok(freed)
    }

    async fn download_file_cancellable<F>(
        &self,
        url: &str,
        dest: &Path,
        fallback_total: u64,
        cancel: Option<&AtomicBool>,
        on_progress: &mut F,
    ) -> Result<()>
    where
        F: FnMut(u64, u64) + Send,
    {
        const MAX_ATTEMPTS: usize = 4;
        // Clear any stale partial file from a previous run so attempt 1 never appends across URLs/versions.
        let _ = fs::remove_file(dest);
        let mut last_err = None;
        for attempt in 1..=MAX_ATTEMPTS {
            match self
                .download_file_once_cancellable(url, dest, fallback_total, cancel, on_progress)
                .await
            {
                Ok(()) => return Ok(()),
                Err(ArtelError::Cancelled) => {
                    let _ = fs::remove_file(dest);
                    return Err(ArtelError::Cancelled);
                }
                Err(err @ ArtelError::Http(_)) | Err(err @ ArtelError::Io(_))
                    if is_http_url(url) && attempt < MAX_ATTEMPTS =>
                {
                    let non_retryable = match &err {
                        ArtelError::Http(he) => matches!(
                            he.status().map(|s| s.as_u16()),
                            Some(400 | 401 | 403 | 404 | 407 | 410 | 451)
                        ),
                        _ => false,
                    };
                    if non_retryable {
                        let _ = fs::remove_file(dest);
                        return Err(err);
                    }
                    // Keep partial file on disk so next attempt can resume via HTTP Range.
                    last_err = Some(err);
                    let delay_ms = 1000u64 << (attempt - 1);
                    let mut waited = 0u64;
                    while waited < delay_ms {
                        let step = (delay_ms - waited).min(100);
                        tokio::time::sleep(Duration::from_millis(step)).await;
                        waited += step;
                        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
                            let _ = fs::remove_file(dest);
                            return Err(ArtelError::Cancelled);
                        }
                    }
                }
                Err(err) => {
                    let _ = fs::remove_file(dest);
                    return Err(err);
                }
            }
        }
        let _ = fs::remove_file(dest);
        Err(last_err.unwrap_or_else(|| ArtelError::Io(io::Error::other("download failed"))))
    }

    async fn download_file_once_cancellable<F>(
        &self,
        url: &str,
        dest: &Path,
        fallback_total: u64,
        cancel: Option<&AtomicBool>,
        on_progress: &mut F,
    ) -> Result<()>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ArtelError::Cancelled);
        }
        if !is_http_url(url) {
            let src = PathBuf::from(url);
            let total = fs::metadata(&src)?.len();
            on_progress(0, total);
            copy_file_cancelable(&src, dest, cancel)?;
            on_progress(total, total);
            return Ok(());
        }
        use tokio::io::AsyncWriteExt;
        let existing_len = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
        let mut req = self.http.get(url);
        if existing_len > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={existing_len}-"));
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && existing_len > 0 {
            let _ = fs::remove_file(dest);
            return Err(ArtelError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP 416 Range Not Satisfiable; resetting partial download",
            )));
        }
        let mut resp = resp.error_for_status()?;
        let content_range_ok = resp
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|cr| cr.starts_with(&format!("bytes {existing_len}-")));
        let is_partial =
            resp.status() == reqwest::StatusCode::PARTIAL_CONTENT && existing_len > 0 && content_range_ok;
        if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT && existing_len > 0 && !content_range_ok {
            let _ = fs::remove_file(dest);
            return Err(ArtelError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP 206 returned unexpected Content-Range; resetting partial download",
            )));
        }
        let start_offset = if is_partial { existing_len } else { 0 };
        let total = if is_partial {
            resp.content_length()
                .map(|rem| rem + start_offset)
                .unwrap_or(fallback_total)
        } else {
            resp.content_length().unwrap_or(fallback_total)
        };
        let mut downloaded: u64 = start_offset;
        let mut last_reported: u64 = start_offset;
        on_progress(downloaded, total);
        let mut file = if is_partial {
            tokio::fs::OpenOptions::new()
                .append(true)
                .open(dest)
                .await?
        } else {
            tokio::fs::File::create(dest).await?
        };
        while let Some(chunk) = resp.chunk().await? {
            if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
                drop(file);
                let _ = fs::remove_file(dest);
                return Err(ArtelError::Cancelled);
            }
            file.write_all(&chunk).await?;
            downloaded += chunk.len() as u64;
            if downloaded - last_reported >= 256 * 1024 || (total > 0 && downloaded >= total) {
                last_reported = downloaded;
                on_progress(downloaded, total);
            }
        }
        file.flush().await?;
        on_progress(downloaded, total);
        Ok(())
    }
}

fn platform_matches_current(platform_key: &str) -> bool {
    let prefix = match (current_os(), current_arch()) {
        ("windows", "x64") => "windows-x86_64",
        ("windows", "arm64") => "windows-aarch64",
        ("linux", "x64") => "linux-x86_64",
        ("linux", "arm64") => "linux-aarch64",
        ("macos", "arm64") => "darwin-aarch64",
        ("macos", "x64") => "darwin-x86_64",
        _ => return true,
    };
    platform_key.starts_with(prefix)
}

fn copy_file_cancelable(src: &Path, dest: &Path, cancel: Option<&AtomicBool>) -> Result<()> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dest)?;
    let mut buf = [0u8; 256 * 1024];
    loop {
        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            drop(writer);
            let _ = fs::remove_file(dest);
            return Err(ArtelError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn extract_artifact(archive: &Path, dest: &Path, kind: &ArtifactType, entry: &str) -> Result<()> {
    match kind {
        ArtifactType::Zip => {
            let file = File::open(archive)?;
            let mut zip = zip::ZipArchive::new(file)?;
            if zip.len() > MAX_EXTRACT_ENTRIES {
                return Err(ArtelError::InvalidRegistry(format!(
                    "zip exceeds {MAX_EXTRACT_ENTRIES} entries"
                )));
            }
            let mut total_written = 0u64;
            for i in 0..zip.len() {
                let mut zf = zip.by_index(i)?;
                let Some(rel) = zf.enclosed_name().map(PathBuf::from) else {
                    return Err(ArtelError::InvalidRegistry(
                        "zip contains unsafe path entry".to_string(),
                    ));
                };
                if zf.name().contains(':') {
                    return Err(ArtelError::InvalidRegistry(
                        "zip contains forbidden ':' stream entry".to_string(),
                    ));
                }
                if let Some(mode) = zf.unix_mode() {
                    if (mode & 0o170000) == 0o120000 {
                        return Err(ArtelError::InvalidRegistry(
                            "zip contains forbidden symlink entry".to_string(),
                        ));
                    }
                }
                let out_path = dest.join(rel);
                if zf.is_dir() {
                    fs::create_dir_all(&out_path)?;
                } else {
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let remaining = MAX_EXTRACT_BYTES.saturating_sub(total_written);
                    let compressed = zf.compressed_size();
                    let mut out_file = File::create(&out_path)?;
                    let copied = {
                        use std::io::Read;
                        io::copy(&mut (&mut zf).take(remaining.saturating_add(1)), &mut out_file)?
                    };
                    total_written = total_written.saturating_add(copied);
                    if total_written > MAX_EXTRACT_BYTES {
                        let _ = fs::remove_file(&out_path);
                        return Err(ArtelError::InvalidRegistry(
                            "zip exceeds max uncompressed size".to_string(),
                        ));
                    }
                    if copied > 10 * 1024 * 1024 && compressed > 0 && copied / compressed > 100 {
                        let _ = fs::remove_file(&out_path);
                        return Err(ArtelError::InvalidRegistry(
                            "zip entry exceeds max compression ratio".to_string(),
                        ));
                    }
                    #[cfg(unix)]
                    if let Some(mode) = zf.unix_mode() {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o777));
                    }
                }
            }
        }
        ArtifactType::TarGz => {
            let file = File::open(archive)?;
            let gz = flate2::read::GzDecoder::new(file);
            let mut tar = tar::Archive::new(gz);
            let mut count = 0usize;
            let mut total_written = 0u64;
            for item in tar.entries()? {
                count += 1;
                if count > MAX_EXTRACT_ENTRIES {
                    return Err(ArtelError::InvalidRegistry(format!(
                        "tar exceeds {MAX_EXTRACT_ENTRIES} entries"
                    )));
                }
                let mut e = item?;
                let et = e.header().entry_type();
                if et.is_symlink() || et.is_hard_link() || et.is_block_special() || et.is_character_special() || et.is_fifo() {
                    return Err(ArtelError::InvalidRegistry(
                        "tar contains forbidden link/special entry".to_string(),
                    ));
                }
                total_written = total_written.saturating_add(e.header().size()?);
                if total_written > MAX_EXTRACT_BYTES {
                    return Err(ArtelError::InvalidRegistry(
                        "tar exceeds max uncompressed size".to_string(),
                    ));
                }
                let path = e.path()?;
                if path.to_string_lossy().contains(':')
                    || path.is_absolute()
                    || path.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir
                                | std::path::Component::RootDir
                                | std::path::Component::Prefix(_)
                        )
                    })
                {
                    return Err(ArtelError::InvalidRegistry(
                        "tar contains unsafe path entry".to_string(),
                    ));
                }
                e.unpack_in(dest)?;
            }
        }
        ArtifactType::Binary | ArtifactType::Jar => {
            if !is_safe_rel_path(entry) {
                return Err(ArtelError::InvalidRegistry(format!(
                    "unsafe entry '{entry}'"
                )));
            }
            let target = dest.join(entry);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(archive, target)?;
        }
    }
    Ok(())
}

fn copy_preserved_files(from: &Path, to: &Path, files: &[String]) -> Result<()> {
    if !from.exists() {
        return Ok(());
    }
    for rel in files {
        if !is_safe_rel_path(rel) {
            continue;
        }
        let src = from.join(rel);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let dst = to.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += dir_size(&p);
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn infer_version_from_text(text: &str) -> Option<String> {
    let mut cleaned = text.trim();
    for ext in [".jar", ".exe", ".bat", ".cmd", ".zip", ".tar.gz"] {
        if let Some(s) = cleaned.strip_suffix(ext) {
            cleaned = s;
            break;
        }
    }
    let mut best: Option<String> = None;
    for token in cleaned.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
        let trimmed = token.trim_start_matches('v').trim_matches('.');
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() >= 2
            && parts.iter().take(2).all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            && is_safe_version(trimmed)
        {
            best = Some(trimmed.to_string());
        }
    }
    best
}

fn artifact_filename(url: &str, app_id: &str, version: &str, kind: &ArtifactType) -> String {
    let clean_url = url.split(['?', '#']).next().unwrap_or(url);
    if let Some(name) = clean_url.rsplit(['/', '\\']).next() {
        if !name.is_empty()
            && name.contains('.')
            && !name.contains("..")
            && !name.contains(':')
            && !name.contains('\0')
        {
            return name.to_string();
        }
    }
    let ext = match kind {
        ArtifactType::Zip => "zip",
        ArtifactType::TarGz => "tar.gz",
        ArtifactType::Jar => "jar",
        ArtifactType::Binary => "bin",
    };
    format!("{app_id}-{version}.{ext}")
}

fn split_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
