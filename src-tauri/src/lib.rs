use artel_core::{
    default_apps_dir, default_data_dir, AppEntry, InstalledApp, LauncherConfig, LauncherCore,
    LauncherState, MirrorReport, Registry, StorageInfo, DEFAULT_LAUNCHER_UPDATE_URL,
    DEFAULT_REGISTRY_URL, FALLBACK_REGISTRY_URL,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent,
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartExt};
use tauri_plugin_updater::UpdaterExt;

#[derive(Serialize)]
struct LauncherUpdateInfo {
    available: bool,
    current_version: String,
    version: Option<String>,
    notes: Option<String>,
    endpoint: String,
}

fn percent_decode_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_local_mirror_dir(registry_source: &str) -> Option<PathBuf> {
    let trimmed = registry_source.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        return None;
    }
    let raw_path = if trimmed.starts_with("file://") {
        url::Url::parse(trimmed)
            .ok()
            .and_then(|u| u.to_file_path().ok())
            .unwrap_or_else(|| PathBuf::from(trimmed.strip_prefix("file:///").unwrap_or(trimmed)))
    } else {
        PathBuf::from(trimmed)
    };
    if raw_path.is_dir() {
        Some(raw_path)
    } else {
        raw_path.parent().map(Path::to_path_buf)
    }
}

fn resolve_updater_endpoint(registry_source: &str) -> String {
    let trimmed = registry_source.trim();
    if trimmed == DEFAULT_REGISTRY_URL || trimmed == FALLBACK_REGISTRY_URL || trimmed.is_empty() {
        return DEFAULT_LAUNCHER_UPDATE_URL.to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let base = trimmed
            .strip_suffix("/registry.json")
            .unwrap_or(trimmed)
            .trim_end_matches('/');
        return format!("{base}/launcher/latest.json");
    }
    if let Some(dir) = resolve_local_mirror_dir(trimmed) {
        return dir.join("launcher").join("latest.json").to_string_lossy().to_string();
    }
    DEFAULT_LAUNCHER_UPDATE_URL.to_string()
}

struct LocalMirrorServer {
    endpoint: String,
    stop: Arc<AtomicBool>,
}

impl Drop for LocalMirrorServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn start_local_mirror_server(mirror_dir: PathBuf) -> Result<LocalMirrorServer, String> {
    let latest_path = mirror_dir.join("launcher").join("latest.json");
    if !latest_path.exists() {
        return Err(format!(
            "Local mirror launcher manifest not found: {}",
            latest_path.display()
        ));
    }

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let base_url = format!("http://127.0.0.1:{port}");
    let base_url_thread = base_url.clone();
    let launcher_dir = mirror_dir.join("launcher");

    std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf) else {
                        continue;
                    };
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let req_path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let path_only = req_path.split('?').next().unwrap_or("/");

                    if path_only == "/launcher/latest.json" {
                        let Ok(raw) = std::fs::read_to_string(launcher_dir.join("latest.json"))
                        else {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        };
                        let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&raw) else {
                            let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        };
                        if let Some(platforms) =
                            json.get_mut("platforms").and_then(|v| v.as_object_mut())
                        {
                            for entry in platforms.values_mut() {
                                if let Some(u) = entry.get("url").and_then(|v| v.as_str()) {
                                    let safe = u
                                        .split('/')
                                        .all(|seg| !seg.is_empty() && seg != "..")
                                        && !u.contains('\\')
                                        && !u.contains(':');
                                    if u.starts_with("launcher/") && safe {
                                        entry["url"] = serde_json::Value::String(format!(
                                            "{base_url_thread}/{u}"
                                        ));
                                    } else if !u.starts_with("http://")
                                        && !u.starts_with("https://")
                                        && safe
                                    {
                                        entry["url"] = serde_json::Value::String(format!(
                                            "{base_url_thread}/launcher/{u}"
                                        ));
                                    }
                                }
                            }
                        }
                        let body = serde_json::to_vec(&json).unwrap_or_default();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                    } else if let Some(rel) = path_only.strip_prefix("/launcher/") {
                        let decoded_segments: Vec<String> = rel
                            .split('/')
                            .map(percent_decode_segment)
                            .collect();
                        let valid_rel = (decoded_segments.len() == 1 || decoded_segments.len() == 2)
                            && decoded_segments.iter().all(|s| {
                                !s.is_empty()
                                    && s != ".."
                                    && !s.contains('/')
                                    && !s.contains('\\')
                                    && !s.contains(':')
                                    && !s.contains('\0')
                            });
                        if !valid_rel {
                            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        let mut target = launcher_dir.clone();
                        for seg in decoded_segments {
                            target.push(seg);
                        }
                        let (Ok(canon_root), Ok(canon_target)) = (
                            std::fs::canonicalize(&launcher_dir),
                            std::fs::canonicalize(&target),
                        ) else {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        };
                        if !canon_target.starts_with(&canon_root) || !canon_target.is_file() {
                            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        let Ok(mut file) = std::fs::File::open(&canon_target) else {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        };
                        let Ok(meta) = file.metadata() else {
                            continue;
                        };
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            meta.len()
                        );
                        if stream.write_all(header.as_bytes()).is_ok() {
                            let _ = std::io::copy(&mut file, &mut stream);
                        }
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });

    Ok(LocalMirrorServer {
        endpoint: format!("{base_url}/launcher/latest.json"),
        stop,
    })
}

fn prepare_updater_endpoint(
    registry_source: &str,
) -> Result<(String, String, Option<LocalMirrorServer>), String> {
    let display = resolve_updater_endpoint(registry_source);
    if let Some(mirror_dir) = resolve_local_mirror_dir(registry_source) {
        let srv = start_local_mirror_server(mirror_dir)?;
        let http_url = srv.endpoint.clone();
        Ok((http_url, display, Some(srv)))
    } else {
        Ok((display.clone(), display, None))
    }
}

#[derive(Serialize)]
struct LauncherInfo {
    version: String,
    os: String,
    arch: String,
    updater_endpoint: String,
}

#[tauri::command]
fn get_launcher_info(handle: AppHandle, app_state: State<'_, AppState>) -> LauncherInfo {
    let config = app_state.core.load_config().unwrap_or_default();
    LauncherInfo {
        version: handle.package_info().version.to_string(),
        os: artel_core::current_os().to_string(),
        arch: artel_core::current_arch().to_string(),
        updater_endpoint: resolve_updater_endpoint(&config.registry_source),
    }
}

#[tauri::command]
async fn check_launcher_update(
    handle: AppHandle,
    app_state: State<'_, AppState>,
) -> Result<LauncherUpdateInfo, String> {
    let config = app_state.core.load_config().unwrap_or_default();
    let (http_endpoint, display_endpoint, _local_srv) =
        prepare_updater_endpoint(&config.registry_source)?;
    let url = http_endpoint
        .parse()
        .map_err(|e: url::ParseError| e.to_string())?;
    let updater = handle
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;

    let current_version = handle.package_info().version.to_string();
    let check_res = updater.check().await.map_err(|e| {
        let msg = e.to_string();
        if msg.contains("None of the fallback platforms") {
            format!(
                "Update for {}-{} is not published yet (release build may still be in progress).",
                artel_core::current_os(),
                artel_core::current_arch()
            )
        } else {
            msg
        }
    })?;
    match check_res {
        Some(update) => Ok(LauncherUpdateInfo {
            available: true,
            current_version,
            version: Some(update.version),
            notes: update.body,
            endpoint: display_endpoint,
        }),
        None => Ok(LauncherUpdateInfo {
            available: false,
            current_version,
            version: None,
            notes: None,
            endpoint: display_endpoint,
        }),
    }
}

#[tauri::command]
async fn install_launcher_update(
    handle: AppHandle,
    app_state: State<'_, AppState>,
) -> Result<bool, String> {
    let config = app_state.core.load_config().unwrap_or_default();
    let (http_endpoint, _display_endpoint, _local_srv) =
        prepare_updater_endpoint(&config.registry_source)?;
    let url = http_endpoint
        .parse()
        .map_err(|e: url::ParseError| e.to_string())?;
    let updater = handle
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;

    let Some(update) = updater.check().await.map_err(|e| {
        app_state
            .core
            .log_event("ERROR", &format!("install_launcher_update check failed: {e}"));
        e.to_string()
    })? else {
        app_state
            .core
            .log_event("INFO", "install_launcher_update: already up to date");
        return Ok(false);
    };
    app_state.core.log_event(
        "INFO",
        &format!("install_launcher_update: downloading v{}", update.version),
    );
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| {
            app_state
                .core
                .log_event("ERROR", &format!("install_launcher_update failed: {e}"));
            e.to_string()
        })?;
    app_state
        .core
        .log_event("INFO", "install_launcher_update: restarting");
    handle.restart();
}

const EMBEDDED_FALLBACK_REGISTRY: &str = include_str!("../../registry/registry.example.json");

struct AppState {
    core: LauncherCore,
    mirror_running: Arc<AtomicBool>,
    mirror_cancel: Arc<AtomicBool>,
    install_cancels: Arc<Mutex<BTreeMap<String, Arc<AtomicBool>>>>,
    state_lock: Arc<Mutex<()>>,
    config_lock: Arc<Mutex<()>>,
    loaded_registry: Arc<Mutex<Option<Registry>>>,
}

struct ResetBoolGuard(Arc<AtomicBool>);
impl Drop for ResetBoolGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct InstallCancelGuard {
    map: Arc<Mutex<BTreeMap<String, Arc<AtomicBool>>>>,
    app_id: String,
}
impl Drop for InstallCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            map.remove(&self.app_id);
        }
    }
}

#[derive(Serialize)]
struct DashboardPayload {
    registry: Registry,
    state: LauncherState,
    running_ids: Vec<String>,
    source: String,
    registry_source: String,
    signature_verified: bool,
}

#[tauri::command]
async fn load_dashboard(app_state: State<'_, AppState>) -> Result<DashboardPayload, String> {
    let config = app_state.core.load_config().unwrap_or_default();
    let (registry, source, signature_verified) = match app_state
        .core
        .load_registry_with_meta(&config.registry_source)
        .await
    {
        Ok(triple) => triple,
        Err(artel_core::ArtelError::InvalidSignature(msg)) => {
            app_state
                .core
                .log_event("ERROR", &format!("load_dashboard invalid signature: {msg}"));
            return Err(format!("Invalid registry signature: {msg}"));
        }
        Err(err) => {
            app_state.core.log_event(
                "WARN",
                &format!(
                    "load_dashboard failed for '{}', falling back to embedded registry: {err}",
                    config.registry_source
                ),
            );
            let reg: Registry =
                serde_json::from_str(EMBEDDED_FALLBACK_REGISTRY).map_err(|e| e.to_string())?;
            (reg, "embedded-fallback".to_string(), false)
        }
    };

    if let Ok(mut reg_guard) = app_state.loaded_registry.lock() {
        *reg_guard = Some(registry.clone());
    }
    let state = app_state.core.load_state().map_err(|e| e.to_string())?;
    let running_ids = state
        .apps
        .iter()
        .filter_map(|(id, app)| {
            LauncherCore::is_installed_app_running(app).then(|| id.clone())
        })
        .collect();

    Ok(DashboardPayload {
        registry,
        state,
        running_ids,
        source,
        registry_source: config.registry_source,
        signature_verified,
    })
}

#[tauri::command]
fn get_config(app_state: State<'_, AppState>) -> Result<LauncherConfig, String> {
    app_state.core.load_config().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_registry_source(
    app_state: State<'_, AppState>,
    source: String,
) -> Result<LauncherConfig, String> {
    let _cfg_guard = app_state.config_lock.lock().map_err(|_| "Config lock poisoned".to_string())?;
    let mut config = app_state.core.load_config().unwrap_or_default();
    let trimmed = source.trim();
    config.registry_source = if trimmed.is_empty() {
        DEFAULT_REGISTRY_URL.to_string()
    } else {
        trimmed.to_string()
    };
    app_state
        .core
        .save_config(&config)
        .map_err(|e| e.to_string())?;
    Ok(config)
}

#[tauri::command]
fn set_locale(app_state: State<'_, AppState>, locale: String) -> Result<LauncherConfig, String> {
    let _cfg_guard = app_state.config_lock.lock().map_err(|_| "Config lock poisoned".to_string())?;
    let mut config = app_state.core.load_config().unwrap_or_default();
    config.locale = match locale.trim().to_lowercase().as_str() {
        "ru" => "ru".to_string(),
        "en" => "en".to_string(),
        _ => "auto".to_string(),
    };
    app_state
        .core
        .save_config(&config)
        .map_err(|e| e.to_string())?;
    Ok(config)
}

#[tauri::command]
fn set_mirror_dir(
    app_state: State<'_, AppState>,
    mirror_dir: String,
) -> Result<LauncherConfig, String> {
    let _cfg_guard = app_state.config_lock.lock().map_err(|_| "Config lock poisoned".to_string())?;
    let mut config = app_state.core.load_config().unwrap_or_default();
    config.mirror_dir = mirror_dir.trim().to_string();
    app_state
        .core
        .save_config(&config)
        .map_err(|e| e.to_string())?;
    Ok(config)
}

#[derive(Clone, Serialize)]
struct MirrorProgress {
    label: String,
    downloaded: u64,
    total: u64,
}

#[tauri::command]
fn cancel_export_mirror(app_state: State<'_, AppState>) {
    app_state.mirror_cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
async fn export_mirror(
    handle: AppHandle,
    app_state: State<'_, AppState>,
    dest_dir: String,
    latest_only: bool,
    current_os_only: Option<bool>,
) -> Result<MirrorReport, String> {
    let trimmed = dest_dir.trim();
    if trimmed.is_empty() {
        return Err("Destination folder is required".to_string());
    }
    let mut config = app_state.core.load_config().unwrap_or_default();
    if config.mirror_dir != trimmed {
        config.mirror_dir = trimmed.to_string();
        let _ = app_state.core.save_config(&config);
    }
    if app_state
        .mirror_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Mirror export is already running".to_string());
    }
    let _mirror_guard = ResetBoolGuard(app_state.mirror_running.clone());
    app_state.mirror_cancel.store(false, Ordering::Relaxed);
    let cancel = app_state.mirror_cancel.clone();
    let (registry, _) = app_state
        .core
        .load_registry_from_source(&config.registry_source)
        .await
        .map_err(|e| e.to_string())?;
    match app_state
        .core
        .export_mirror_cancellable(
            &registry,
            &PathBuf::from(trimmed),
            latest_only,
            current_os_only.unwrap_or(false),
            Some(cancel),
            move |label, downloaded, total| {
                let _ = handle.emit(
                    "mirror-progress",
                    MirrorProgress {
                        label,
                        downloaded,
                        total,
                    },
                );
            },
        )
        .await
    {
        Ok(rep) => {
            app_state.core.log_event(
                "INFO",
                &format!(
                    "export_mirror done: {} apps, {} artifacts, {} failed -> {}",
                    rep.apps_exported,
                    rep.artifacts_exported,
                    rep.failed.len(),
                    rep.manifest_path
                ),
            );
            for item in &rep.failed {
                app_state
                    .core
                    .log_event("WARN", &format!("export_mirror skipped: {item}"));
            }
            Ok(rep)
        }
        Err(e) => {
            app_state
                .core
                .log_event("ERROR", &format!("export_mirror failed: {e}"));
            Err(e.to_string())
        }
    }
}

#[derive(Clone, Serialize)]
struct DownloadProgress {
    app_id: String,
    downloaded: u64,
    total: u64,
}

#[tauri::command]
fn cancel_install_app(app_state: State<'_, AppState>, app_id: String) {
    if let Ok(map) = app_state.install_cancels.lock() {
        if let Some(flag) = map.get(&app_id) {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

#[tauri::command]
async fn install_app(
    handle: AppHandle,
    app_state: State<'_, AppState>,
    app: AppEntry,
    version: String,
) -> Result<InstalledApp, String> {
    let cfg = app_state.core.load_config().unwrap_or_default();
    let mirror_dir = resolve_local_mirror_dir(&cfg.registry_source);
    // Trust boundary: if a registry is loaded in memory, resolve AppEntry from it rather than
    // trusting arbitrary artifact URLs/hashes/preserve_files from the WebView.
    let trusted_app = if let Ok(reg_guard) = app_state.loaded_registry.lock() {
        if let Some(reg) = reg_guard.as_ref() {
            reg.apps
                .iter()
                .find(|a| a.id == app.id)
                .cloned()
                .ok_or_else(|| format!("App '{}' not found in loaded registry", app.id))?
        } else {
            app
        }
    } else {
        app
    };
    artel_core::validate_app_entry_with_mirror(&trusted_app, mirror_dir.as_deref())
        .map_err(|e| e.to_string())?;
    if !artel_core::is_safe_version(&version) {
        return Err(format!("unsafe version '{version}'"));
    }
    let app = trusted_app;
    let app_id = app.id.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut map = app_state
            .install_cancels
            .lock()
            .map_err(|_| "Install lock poisoned".to_string())?;
        if map.contains_key(&app_id) {
            return Err(format!("Install or update for '{app_id}' is already running"));
        }
        map.insert(app_id.clone(), cancel.clone());
    }
    let _install_guard = InstallCancelGuard {
        map: app_state.install_cancels.clone(),
        app_id: app_id.clone(),
    };
    app_state
        .core
        .install_version_cancellable(&app, &version, Some(cancel.as_ref()), move |downloaded, total| {
            let _ = handle.emit(
                "download-progress",
                DownloadProgress {
                    app_id: app_id.clone(),
                    downloaded,
                    total,
                },
            );
        })
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("URL contains control characters".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("Only http/https URLs are allowed".to_string());
    }
    let safe_url = parsed.as_str();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", safe_url])
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    Command::new("open")
        .arg(safe_url)
        .spawn()
        .map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    Command::new("xdg-open")
        .arg(safe_url)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn launch_app(
    app_state: State<'_, AppState>,
    app_id: String,
    default_args: Vec<String>,
    health_url: Option<String>,
) -> Result<u32, String> {
    if !artel_core::is_safe_id(&app_id) {
        return Err(format!("unsafe app id '{app_id}'"));
    }
    let (resolved_args, resolved_health) = if let Ok(reg_guard) = app_state.loaded_registry.lock() {
        if let Some(entry) = reg_guard
            .as_ref()
            .and_then(|r| r.apps.iter().find(|a| a.id == app_id))
        {
            (entry.default_args.clone(), entry.health_url.clone())
        } else {
            (default_args, health_url)
        }
    } else {
        (default_args, health_url)
    };
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    let pid = app_state
        .core
        .launch_app(&app_id, &resolved_args)
        .map_err(|e| e.to_string())?;
    drop(_state_guard);

    // VodianoyBase opens its own browser page on startup; skip launcher auto-open to avoid duplicate tabs.
    // Only probe http/https loopback URLs to prevent arbitrary host/port probing via IPC.
    if let Some(url) = resolved_health.filter(|_| app_id != "vodianoy-base") {
        if let Ok(parsed) = url::Url::parse(url.trim()) {
            let is_loopback = matches!(
                parsed.host_str(),
                Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
            );
            if (parsed.scheme() == "http" || parsed.scheme() == "https") && is_loopback {
                if let Some(port) = parsed.port_or_known_default() {
                    let host = parsed.host_str().unwrap_or("127.0.0.1");
                    let addr = if host.contains(':') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    let safe_url = parsed.as_str().to_string();
                    std::thread::spawn(move || {
                        for _ in 0..40 {
                            if std::net::TcpStream::connect(&addr).is_ok() {
                                let _ = open_url(safe_url);
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(400));
                        }
                    });
                }
            }
        }
    }

    Ok(pid)
}

#[tauri::command]
fn stop_app(app_state: State<'_, AppState>, app_id: String) -> Result<bool, String> {
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    app_state
        .core
        .stop_app(&app_id, Duration::from_secs(8))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn uninstall_app(
    app_state: State<'_, AppState>,
    app_id: String,
    app_name: Option<String>,
    remove_user_data: Option<bool>,
) -> Result<(), String> {
    let resolved_name = if let Ok(reg_guard) = app_state.loaded_registry.lock() {
        reg_guard
            .as_ref()
            .and_then(|r| r.apps.iter().find(|a| a.id == app_id).map(|a| a.name.clone()))
            .or(app_name)
    } else {
        app_name
    };
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    app_state
        .core
        .uninstall_app_with_options(
            &app_id,
            resolved_name.as_deref(),
            remove_user_data.unwrap_or(false),
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn switch_app_version(
    app_state: State<'_, AppState>,
    app_id: String,
    version: String,
) -> Result<InstalledApp, String> {
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    app_state
        .core
        .switch_app_version(&app_id, &version)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_app_version(
    app_state: State<'_, AppState>,
    app_id: String,
    version: String,
) -> Result<InstalledApp, String> {
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    app_state
        .core
        .remove_app_version(&app_id, &version)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_launch_args(
    app_state: State<'_, AppState>,
    app_id: String,
    args: String,
) -> Result<(), String> {
    let _state_guard = app_state.state_lock.lock().map_err(|_| "State lock poisoned".to_string())?;
    app_state
        .core
        .set_launch_args(&app_id, args)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_storage_info(app_state: State<'_, AppState>) -> Result<StorageInfo, String> {
    app_state.core.storage_info().map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_staging_cache(app_state: State<'_, AppState>) -> Result<u64, String> {
    app_state.core.clear_staging().map_err(|e| e.to_string())
}

#[tauri::command]
fn link_existing_app(
    app_state: State<'_, AppState>,
    app_id: String,
    path: String,
    version: Option<String>,
) -> Result<InstalledApp, String> {
    if !artel_core::is_safe_id(&app_id) {
        return Err(format!("unsafe app id '{app_id}'"));
    }
    let entry_hint = if let Ok(reg_guard) = app_state.loaded_registry.lock() {
        reg_guard.as_ref().and_then(|r| {
            r.apps.iter().find(|a| a.id == app_id).and_then(|a| {
                a.versions
                    .iter()
                    .flat_map(|v| v.artifacts.iter())
                    .find(|ar| {
                        (ar.os == artel_core::current_os() && ar.arch == artel_core::current_arch())
                            || (ar.os == "any" && ar.arch == "any")
                    })
                    .map(|ar| ar.entry.clone())
            })
        })
    } else {
        None
    };
    let _state_guard = app_state
        .state_lock
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let linked = app_state
        .core
        .link_existing_app(&app_id, &path, version.as_deref(), entry_hint.as_deref())
        .map_err(|e| e.to_string())?;
    app_state.core.log_event(
        "INFO",
        &format!(
            "link_existing_app: {} -> {} ({})",
            app_id,
            linked.custom_dir.as_deref().unwrap_or(""),
            linked.current_version
        ),
    );
    Ok(linked)
}

#[tauri::command]
fn open_app_dir(app_state: State<'_, AppState>, app_id: String) -> Result<(), String> {
    if !artel_core::is_safe_id(&app_id) {
        return Err(format!("unsafe app id '{app_id}'"));
    }
    let state = app_state.core.load_state().map_err(|e| e.to_string())?;
    let target = if let Some(inst) = state.apps.get(&app_id) {
        if let Some(custom) = inst.custom_dir.as_deref().filter(|s| !s.is_empty()) {
            PathBuf::from(custom)
        } else if artel_core::is_safe_version(&inst.current_version) {
            let ver_dir = app_state.core.version_dir(&app_id, &inst.current_version);
            if ver_dir.exists() {
                ver_dir
            } else {
                app_state.core.apps_dir().join(&app_id)
            }
        } else {
            app_state.core.apps_dir().join(&app_id)
        }
    } else {
        app_state.core.apps_dir().join(&app_id)
    };
    if !target.exists() {
        return Err(format!("App folder does not exist: {}", target.display()));
    }
    open_dir_checked(&target)
}

#[tauri::command]
fn open_logs_dir(app_state: State<'_, AppState>) -> Result<(), String> {
    let dir = app_state.core.logs_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    open_dir_checked(&dir)
}

fn open_dir_checked(target: &Path) -> Result<(), String> {
    if !target.is_dir() {
        return Err(format!("Directory does not exist: {}", target.display()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        Command::new("explorer")
            .arg(target)
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    Command::new("open")
        .arg(target)
        .spawn()
        .map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    Command::new("xdg-open")
        .arg(target)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn open_path(app_state: State<'_, AppState>, path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Path is required".to_string());
    }
    let raw = PathBuf::from(trimmed);
    let data_dir = app_state.core.data_dir.clone();
    let apps_dir = app_state.core.apps_dir();
    if raw == data_dir || raw == apps_dir {
        let _ = std::fs::create_dir_all(&raw);
    }
    let canon_target = std::fs::canonicalize(&raw).map_err(|e| e.to_string())?;
    let allowed_roots = [
        std::fs::canonicalize(data_dir).ok(),
        std::fs::canonicalize(apps_dir).ok(),
    ];
    let allowed = allowed_roots
        .iter()
        .flatten()
        .any(|root| canon_target.starts_with(root));
    if !allowed {
        return Err("Access denied: path is outside Artel directories".to_string());
    }
    open_dir_checked(&canon_target)
}

#[tauri::command]
fn get_autostart(handle: AppHandle) -> Result<bool, String> {
    handle.autolaunch().is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_autostart(handle: AppHandle, enabled: bool) -> Result<bool, String> {
    let mgr = handle.autolaunch();
    if enabled {
        mgr.enable().map_err(|e| e.to_string())?;
    } else {
        mgr.disable().map_err(|e| e.to_string())?;
    }
    mgr.is_enabled().map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let isolated_env = std::env::var_os("ARTEL_DATA_DIR").is_some_and(|v| !v.is_empty())
        || std::env::var_os("ARTEL_APPS_DIR").is_some_and(|v| !v.is_empty());
    if !isolated_env {
        artel_core::migrate_legacy_data_dir();
    } else if std::env::var_os("WEBVIEW2_USER_DATA_FOLDER").is_none_or(|v| v.is_empty()) {
        if let Some(d) = std::env::var_os("ARTEL_DATA_DIR").filter(|v| !v.is_empty()) {
            let wv_dir = PathBuf::from(d).join("webview2");
            let _ = std::fs::create_dir_all(&wv_dir);
            std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", wv_dir);
        }
    }
    let state = AppState {
        core: LauncherCore::new_with_apps_dir(default_data_dir(), default_apps_dir()),
        mirror_running: Arc::new(AtomicBool::new(false)),
        mirror_cancel: Arc::new(AtomicBool::new(false)),
        install_cancels: Arc::new(Mutex::new(BTreeMap::new())),
        state_lock: Arc::new(Mutex::new(())),
        config_lock: Arc::new(Mutex::new(())),
        loaded_registry: Arc::new(Mutex::new(None)),
    };
    state.core.log_event("INFO", "Artel Launcher starting");

    let allow_multi = std::env::var("ARTEL_ALLOW_MULTI_INSTANCE")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mut builder = tauri::Builder::default();
    if !allow_multi {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.unminimize();
                let _ = w.set_always_on_top(true);
                let _ = w.set_focus();
                let _ = w.set_always_on_top(false);
            }
        }));
    }
    builder
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .manage(state)
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Show Artel Launcher", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Artel Launcher")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder.build(app)?;

            if let Some(w) = app.get_webview_window("main") {
                if std::env::args().any(|a| a == "--minimized") {
                    let _ = w.hide();
                } else {
                    let _ = w.show();
                    let _ = w.unminimize();
                    let _ = w.set_always_on_top(true);
                    let _ = w.set_focus();
                    let _ = w.set_always_on_top(false);
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            load_dashboard,
            link_existing_app,
            get_config,
            set_registry_source,
            set_locale,
            set_mirror_dir,
            get_autostart,
            set_autostart,
            export_mirror,
            cancel_export_mirror,
            get_storage_info,
            clear_staging_cache,
            open_path,
            open_app_dir,
            open_logs_dir,
            get_launcher_info,
            check_launcher_update,
            install_launcher_update,
            install_app,
            cancel_install_app,
            launch_app,
            open_url,
            stop_app,
            uninstall_app,
            switch_app_version,
            remove_app_version,
            set_launch_args
        ])
        .run(tauri::generate_context!())
        .expect("error while running Artel Launcher");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_unc_and_cyrillic_mirror_paths() {
        let unc = r"\\npo\share\ГПТ\UserSoftware\419\Artel";
        assert!(resolve_local_mirror_dir(unc).is_some());
        let ep = resolve_updater_endpoint(unc);
        assert!(ep.ends_with(r"launcher\latest.json") || ep.ends_with("launcher/latest.json"));
        assert!(!ep.contains("github.com"));
        assert!(resolve_local_mirror_dir(DEFAULT_REGISTRY_URL).is_none());
        assert_eq!(
            resolve_updater_endpoint(FALLBACK_REGISTRY_URL),
            DEFAULT_LAUNCHER_UPDATE_URL
        );
    }

    #[test]
    fn local_mirror_server_rewrites_manifest_and_serves_payload() {
        let root = std::env::temp_dir().join(format!("artel-mirror-srv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let launcher_dir = root.join("launcher");
        std::fs::create_dir_all(&launcher_dir).unwrap();
        std::fs::write(launcher_dir.join("setup.exe"), b"MZ-TEST").unwrap();
        std::fs::write(
            launcher_dir.join("latest.json"),
            r#"{"version":"0.4.1","platforms":{"windows-x86_64":{"url":"launcher/setup.exe","signature":"sig"}}}"#,
        )
        .unwrap();

        let srv = start_local_mirror_server(root.clone()).unwrap();
        let addr = srv.endpoint.strip_prefix("http://").unwrap().split('/').next().unwrap();

        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /launcher/latest.json HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains(&format!("http://{addr}/launcher/setup.exe")));

        let mut s2 = std::net::TcpStream::connect(addr).unwrap();
        s2.write_all(b"GET /launcher/setup.exe HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut body = Vec::new();
        s2.read_to_end(&mut body).unwrap();
        assert!(body.ends_with(b"MZ-TEST"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_mirror_server_serves_versioned_layout_and_rejects_traversal() {
        let root = std::env::temp_dir().join(format!("artel-mirror-ver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ver_dir = root.join("launcher").join("0.4.3");
        std::fs::create_dir_all(&ver_dir).unwrap();
        std::fs::write(ver_dir.join("setup.exe"), b"MZ-VER").unwrap();
        std::fs::write(
            root.join("launcher").join("latest.json"),
            r#"{"version":"0.4.3","platforms":{"windows-x86_64":{"url":"launcher/0.4.3/setup.exe","signature":"sig"}}}"#,
        )
        .unwrap();

        let srv = start_local_mirror_server(root.clone()).unwrap();
        let addr = srv.endpoint.strip_prefix("http://").unwrap().split('/').next().unwrap();

        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /launcher/0.4.3/setup.exe HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut body = Vec::new();
        s.read_to_end(&mut body).unwrap();
        assert!(body.ends_with(b"MZ-VER"));

        let mut bad = std::net::TcpStream::connect(addr).unwrap();
        bad.write_all(b"GET /launcher/../secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut bad_resp = String::new();
        bad.read_to_string(&mut bad_resp).unwrap();
        assert!(bad_resp.contains("400 Bad Request"));

        let mut ads = std::net::TcpStream::connect(addr).unwrap();
        ads.write_all(b"GET /launcher/0.4.3/setup.exe:stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut ads_resp = String::new();
        ads.read_to_string(&mut ads_resp).unwrap();
        assert!(ads_resp.contains("400 Bad Request") || ads_resp.contains("404 Not Found"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
