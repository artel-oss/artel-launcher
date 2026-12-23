use artel_core::{
    default_data_dir, AppEntry, InstalledApp, LauncherConfig, LauncherCore, LauncherState,
    MirrorReport, Registry, StorageInfo, DEFAULT_LAUNCHER_UPDATE_URL, DEFAULT_REGISTRY_URL,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;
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

fn resolve_updater_endpoint(registry_source: &str) -> String {
    let trimmed = registry_source.trim();
    if trimmed == DEFAULT_REGISTRY_URL || trimmed.is_empty() {
        return DEFAULT_LAUNCHER_UPDATE_URL.to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let base = trimmed
            .strip_suffix("/registry.json")
            .unwrap_or(trimmed)
            .trim_end_matches('/');
        return format!("{base}/launcher/latest.json");
    }
    DEFAULT_LAUNCHER_UPDATE_URL.to_string()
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
    let endpoint = resolve_updater_endpoint(&config.registry_source);
    let url = endpoint
        .parse()
        .map_err(|e: url::ParseError| e.to_string())?;
    let updater = handle
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;

    let current_version = handle.package_info().version.to_string();
    match updater.check().await.map_err(|e| e.to_string())? {
        Some(update) => Ok(LauncherUpdateInfo {
            available: true,
            current_version,
            version: Some(update.version),
            notes: update.body,
            endpoint,
        }),
        None => Ok(LauncherUpdateInfo {
            available: false,
            current_version,
            version: None,
            notes: None,
            endpoint,
        }),
    }
}

#[tauri::command]
async fn install_launcher_update(
    handle: AppHandle,
    app_state: State<'_, AppState>,
) -> Result<bool, String> {
    let config = app_state.core.load_config().unwrap_or_default();
    let endpoint = resolve_updater_endpoint(&config.registry_source);
    let url = endpoint
        .parse()
        .map_err(|e: url::ParseError| e.to_string())?;
    let updater = handle
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|e| e.to_string())?
        .build()
        .map_err(|e| e.to_string())?;

    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    handle.restart();
}

const EMBEDDED_FALLBACK_REGISTRY: &str = include_str!("../../registry/registry.example.json");

struct AppState {
    core: LauncherCore,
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
            return Err(format!("Invalid registry signature: {msg}"));
        }
        Err(_) => {
            let reg: Registry =
                serde_json::from_str(EMBEDDED_FALLBACK_REGISTRY).map_err(|e| e.to_string())?;
            (reg, "embedded-fallback".to_string(), false)
        }
    };

    let state = app_state.core.load_state().map_err(|e| e.to_string())?;
    let running_ids = state
        .apps
        .iter()
        .filter_map(|(id, app)| app.pid.filter(|pid| LauncherCore::is_pid_running(*pid)).map(|_| id.clone()))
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
    let (registry, _) = app_state
        .core
        .load_registry_from_source(&config.registry_source)
        .await
        .map_err(|e| e.to_string())?;
    app_state
        .core
        .export_mirror(
            &registry,
            &PathBuf::from(trimmed),
            latest_only,
            current_os_only.unwrap_or(false),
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
        .map_err(|e| e.to_string())
}

#[derive(Clone, Serialize)]
struct DownloadProgress {
    app_id: String,
    downloaded: u64,
    total: u64,
}

#[tauri::command]
async fn install_app(
    handle: AppHandle,
    app_state: State<'_, AppState>,
    app: AppEntry,
    version: String,
) -> Result<InstalledApp, String> {
    let app_id = app.id.clone();
    app_state
        .core
        .install_version_with_progress(&app, &version, move |downloaded, total| {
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
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("Only http/https URLs are allowed".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        Command::new("cmd")
            .args(["/C", "start", "", &url])
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    Command::new("open")
        .arg(&url)
        .spawn()
        .map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    Command::new("xdg-open")
        .arg(&url)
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
    let pid = app_state
        .core
        .launch_app(&app_id, &default_args)
        .map_err(|e| e.to_string())?;

    if let Some(url) = health_url {
        std::thread::spawn(move || {
            let addr = url
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            for _ in 0..40 {
                if std::net::TcpStream::connect(&addr).is_ok() {
                    let _ = open_url(url);
                    return;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        });
    }

    Ok(pid)
}

#[tauri::command]
fn stop_app(app_state: State<'_, AppState>, app_id: String) -> Result<bool, String> {
    app_state
        .core
        .stop_app(&app_id, Duration::from_secs(8))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn uninstall_app(app_state: State<'_, AppState>, app_id: String) -> Result<(), String> {
    app_state
        .core
        .uninstall_app(&app_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_launch_args(
    app_state: State<'_, AppState>,
    app_id: String,
    args: String,
) -> Result<(), String> {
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
fn open_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(path.trim());
    if !target.exists() {
        std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        Command::new("explorer")
            .arg(&target)
            .creation_flags(0x08000000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    Command::new("open")
        .arg(&target)
        .spawn()
        .map_err(|e| e.to_string())?;
    #[cfg(all(unix, not(target_os = "macos")))]
    Command::new("xdg-open")
        .arg(&target)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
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
    let state = AppState {
        core: LauncherCore::new(default_data_dir()),
    };

    tauri::Builder::default()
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

            if std::env::args().any(|a| a == "--minimized") {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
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
            get_config,
            set_registry_source,
            set_locale,
            set_mirror_dir,
            get_autostart,
            set_autostart,
            export_mirror,
            get_storage_info,
            clear_staging_cache,
            open_path,
            get_launcher_info,
            check_launcher_update,
            install_launcher_update,
            install_app,
            launch_app,
            open_url,
            stop_app,
            uninstall_app,
            set_launch_args
        ])
        .run(tauri::generate_context!())
        .expect("error while running Artel Launcher");
}
