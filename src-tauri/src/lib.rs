use artel_core::{default_data_dir, AppEntry, InstalledApp, LauncherCore, LauncherState, Registry};
use serde::Serialize;
use std::path::PathBuf;
use std::time::Duration;
use tauri::State;

const DEFAULT_REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/artel-oss/.github/main/registry/registry.json";

struct AppState {
    core: LauncherCore,
    registry_url: String,
    fallback_registry: PathBuf,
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
            let reg = app_state
                .core
                .load_registry_file(&app_state.fallback_registry)
                .map_err(|e| e.to_string())?;
            (reg, "local-fallback".to_string())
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

#[tauri::command]
async fn install_app(
    app_state: State<'_, AppState>,
    app: AppEntry,
    version: String,
) -> Result<InstalledApp, String> {
    app_state
        .core
        .install_version(&app, &version)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn launch_app(
    app_state: State<'_, AppState>,
    app_id: String,
    default_args: Vec<String>,
) -> Result<u32, String> {
    app_state
        .core
        .launch_app(&app_id, &default_args)
        .map_err(|e| e.to_string())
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
        fallback_registry: PathBuf::from("../registry/registry.example.json"),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            load_dashboard,
            install_app,
            launch_app,
            stop_app,
            uninstall_app,
            set_launch_args
        ])
        .run(tauri::generate_context!())
        .expect("error while running Artel Launcher");
}
