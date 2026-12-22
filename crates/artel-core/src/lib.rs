use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
}

pub type Result<T> = std::result::Result<T, ArtelError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    pub schema_version: u32,
    pub generated_at: String,
    pub apps: Vec<AppEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub tagline: String,
    pub repo: String,
    pub runtime: RuntimeKind,
    #[serde(default)]
    pub preserve_files: Vec<String>,
    #[serde(default)]
    pub default_args: Vec<String>,
    #[serde(default)]
    pub health_url: Option<String>,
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
    pub launch_args: String,
    #[serde(default)]
    pub pid: Option<u32>,
}

pub fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ArtelLauncher")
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
    http: reqwest::Client,
}

impl LauncherCore {
    pub fn new(data_dir: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .user_agent("artel-launcher/0.1.0")
            .build()
            .unwrap_or_default();
        Self { data_dir, http }
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn apps_dir(&self) -> PathBuf {
        self.data_dir.join("apps")
    }

    pub fn version_dir(&self, app_id: &str, version: &str) -> PathBuf {
        self.apps_dir().join(app_id).join(version)
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("staging")
    }

    pub fn load_state(&self) -> Result<LauncherState> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(LauncherState::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_state(&self, state: &LauncherState) -> Result<()> {
        fs::create_dir_all(&self.data_dir)?;
        let tmp = self.data_dir.join("state.json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
        fs::rename(tmp, self.state_path())?;
        Ok(())
    }

    pub async fn fetch_registry(&self, url: &str) -> Result<Registry> {
        let reg: Registry = self.http.get(url).send().await?.error_for_status()?.json().await?;
        Ok(reg)
    }

    pub fn load_registry_file(&self, path: &Path) -> Result<Registry> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn is_pid_running(pid: u32) -> bool {
        let mut sys = System::new();
        let target = Pid::from_u32(pid);
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), false);
        sys.process(target).is_some()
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
        self.download_file(&artifact.url, &archive_path, artifact.size, &mut on_progress)
            .await?;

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
        if target_dir.exists() {
            fs::remove_dir_all(&target_dir)?;
        }
        fs::create_dir_all(&target_dir)?;

        extract_artifact(&archive_path, &target_dir, &artifact.kind, &artifact.entry)?;
        let _ = fs::remove_file(&archive_path);

        let mut state = self.load_state()?;
        if let Some(prev) = state.apps.get(&app.id) {
            let prev_dir = self.version_dir(&app.id, &prev.current_version);
            copy_preserved_files(&prev_dir, &target_dir, &app.preserve_files)?;
        }

        let entry = state
            .apps
            .entry(app.id.clone())
            .or_insert_with(|| InstalledApp {
                id: app.id.clone(),
                current_version: version.version.clone(),
                installed_versions: Vec::new(),
                entry: artifact.entry.clone(),
                launch_args: String::new(),
                pid: None,
            });

        entry.current_version = version.version.clone();
        entry.entry = artifact.entry.clone();
        if !entry.installed_versions.contains(&version.version) {
            entry.installed_versions.push(version.version.clone());
        }

        let result = entry.clone();
        self.save_state(&state)?;
        Ok(result)
    }

    pub fn launch_app(&self, app_id: &str, default_args: &[String]) -> Result<u32> {
        let mut state = self.load_state()?;
        let installed = state
            .apps
            .get_mut(app_id)
            .ok_or_else(|| ArtelError::NotInstalled(app_id.to_string()))?;

        if let Some(pid) = installed.pid {
            if Self::is_pid_running(pid) {
                return Ok(pid);
            }
        }

        let dir = self.version_dir(app_id, &installed.current_version);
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
        installed.pid = Some(pid);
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
                if !Self::is_pid_running(pid) {
                    installed.pid = None;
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
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[target]), false);
            if let Some(still_alive) = sys.process(target) {
                let _ = still_alive.kill();
            }
        }

        installed.pid = None;
        self.save_state(&state)?;
        Ok(true)
    }

    pub fn uninstall_app(&self, app_id: &str) -> Result<()> {
        let mut state = self.load_state()?;
        if let Some(installed) = state.apps.get(app_id) {
            if let Some(pid) = installed.pid {
                if Self::is_pid_running(pid) {
                    return Err(ArtelError::AppRunning(app_id.to_string(), pid));
                }
            }
        }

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
        state.apps.remove(app_id);
        self.save_state(&state)?;
        Ok(())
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

    async fn download_file<F>(
        &self,
        url: &str,
        dest: &Path,
        fallback_total: u64,
        on_progress: &mut F,
    ) -> Result<()>
    where
        F: FnMut(u64, u64) + Send,
    {
        use tokio::io::AsyncWriteExt;
        let mut resp = self.http.get(url).send().await?.error_for_status()?;
        let total = resp.content_length().unwrap_or(fallback_total);
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;
        on_progress(0, total);
        let mut file = tokio::fs::File::create(dest).await?;
        while let Some(chunk) = resp.chunk().await? {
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
            zip.extract(dest)?;
        }
        ArtifactType::TarGz => {
            let file = File::open(archive)?;
            let gz = flate2::read::GzDecoder::new(file);
            let mut tar = tar::Archive::new(gz);
            tar.unpack(dest)?;
        }
        ArtifactType::Binary | ArtifactType::Jar => {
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
        let src = from.join(rel);
        let dst = to.join(rel);
        if src.exists() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(src, dst)?;
        }
    }
    Ok(())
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
