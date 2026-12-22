use artel_core::{default_data_dir, AppEntry, InstalledApp, LauncherCore, LauncherState, Registry};
use serde::Serialize;
use std::process::Command;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

const DEFAULT_REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/artel-oss/.github/main/registry/registry.json";
const EMBEDDED_FALLBACK_REGISTRY: &str = include_str!("../../registry/registry.example.json");

struct AppState {
    core: LauncherCore,
    registry_url: String,
}

#[derive(Serialize)]
struct DashboardPayload {
    registry: Registry,
    state: LauncherState,
    running_ids: Vec<String>,
    source: String,
}

#[tauri::command]
async fn load_dashboard(app_state: State<'_, AppState>) -> Result<DashboardPayload, String> {
    let (registry, source) = match app_state.core.fetch_registry(&app_state.registry_url).await {
        Ok(reg) => (reg, "remote".to_string()),
        Err(_) => {
            let reg: Registry =
                serde_json::from_str(EMBEDDED_FALLBACK_REGISTRY).map_err(|e| e.to_string())?;
            (reg, "embedded-fallback".to_string())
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
    })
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState {
        core: LauncherCore::new(default_data_dir()),
        registry_url: DEFAULT_REGISTRY_URL.to_string(),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            load_dashboard,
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
