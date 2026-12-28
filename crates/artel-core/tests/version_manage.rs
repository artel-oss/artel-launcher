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
            custom_dir: None,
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

#[test]
fn link_existing_app_infers_version_and_unlink_preserves_files() {
    let root = std::env::temp_dir().join(format!("artel-link-app-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let apps_dir = root.join("apps");
    let manual_dir = root.join("manual").join("VodianoyBase");
    fs::create_dir_all(&manual_dir).unwrap();
    let jar = manual_dir.join("vodianoy-base-1.10.7.jar");
    fs::write(&jar, b"PK-TEST").unwrap();

    let core = LauncherCore::new_with_apps_dir(data_dir, apps_dir);
    let linked = core
        .link_existing_app("vodianoy-base", &jar.to_string_lossy(), None, None)
        .unwrap();
    assert_eq!(linked.current_version, "1.10.7");
    assert_eq!(linked.entry, "vodianoy-base-1.10.7.jar");
    assert!(linked.custom_dir.is_some());

    // Unlinking must NEVER delete the user's manual folder or jar
    core.uninstall_app_with_options("vodianoy-base", Some("Artel VodianoyBase"), true)
        .unwrap();
    assert!(jar.exists());
    assert!(core.load_state().unwrap().apps.is_empty());

    // Linking by folder with entry_hint works too
    let exe = manual_dir.join("VodianoyBase.exe");
    fs::write(&exe, b"MZ-TEST").unwrap();
    let linked_dir = core
        .link_existing_app(
            "vodianoy-base",
            &manual_dir.to_string_lossy(),
            Some("1.10.8"),
            Some("VodianoyBase/VodianoyBase.exe"),
        )
        .unwrap();
    assert_eq!(linked_dir.current_version, "1.10.8");
    assert_eq!(linked_dir.entry, "VodianoyBase.exe");

    let _ = fs::remove_dir_all(&root);
}
