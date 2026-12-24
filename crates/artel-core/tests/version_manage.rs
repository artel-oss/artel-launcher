use artel_core::{InstalledApp, LauncherCore, LauncherState};
use std::fs;

#[test]
fn switch_and_remove_old_versions() {
    let root = std::env::temp_dir().join(format!("artel-ver-manage-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let core = LauncherCore::new(root.clone());

    let v1 = core.version_dir("demo", "1.0.0");
    let v2 = core.version_dir("demo", "2.0.0");
    fs::create_dir_all(&v1).unwrap();
    fs::create_dir_all(&v2).unwrap();
    fs::write(v1.join("app.exe"), b"v1").unwrap();
    fs::write(v2.join("app.exe"), b"v2").unwrap();

    let mut version_entries = std::collections::BTreeMap::new();
    version_entries.insert("1.0.0".to_string(), "legacy/app-v1.exe".to_string());
    version_entries.insert("2.0.0".to_string(), "app.exe".to_string());
    let mut state = LauncherState::default();
    state.apps.insert(
        "demo".to_string(),
        InstalledApp {
            id: "demo".to_string(),
            current_version: "2.0.0".to_string(),
            installed_versions: vec!["1.0.0".to_string(), "2.0.0".to_string()],
            entry: "app.exe".to_string(),
            version_entries,
            launch_args: String::new(),
            pid: None,
            pid_start_time: None,
            pid_exe: None,
        },
    );
    core.save_state(&state).unwrap();

    // Cannot remove active version
    assert!(core.remove_app_version("demo", "2.0.0").is_err());

    // Rollback to 1.0.0 (and verify entry switches too!)
    let switched = core.switch_app_version("demo", "1.0.0").unwrap();
    assert_eq!(switched.current_version, "1.0.0");
    assert_eq!(switched.entry, "legacy/app-v1.exe");

    // Remove now-inactive 2.0.0
    let cleaned = core.remove_app_version("demo", "2.0.0").unwrap();
    assert_eq!(cleaned.installed_versions, vec!["1.0.0".to_string()]);
    assert!(!cleaned.version_entries.contains_key("2.0.0"));
    assert!(!v2.exists());
    assert!(v1.exists());

    let _ = fs::remove_dir_all(&root);
}
