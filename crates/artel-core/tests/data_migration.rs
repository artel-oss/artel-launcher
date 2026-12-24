use artel_core::migrate_dirs;
use std::fs;

#[test]
fn merges_legacy_state_and_apps_even_when_new_dir_exists() {
    let root = std::env::temp_dir().join(format!("artel-migrate-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);

    let legacy = root.join("ArtelLauncher");
    let new_data = root.join("Artel").join("Launcher");
    let new_apps = root.join("Artel").join("Apps");

    // Simulate corp PC failure: new_data already has logs/ and empty state.json
    fs::create_dir_all(new_data.join("logs")).unwrap();
    fs::write(new_data.join("logs").join("launcher.log"), b"started\n").unwrap();
    fs::write(new_data.join("state.json"), br#"{"apps":{}}"#).unwrap();

    // Legacy dir still has real installed app, populated state.json, and config.json
    let old_app_ver = legacy.join("apps").join("vodianoy-base").join("1.10.5");
    fs::create_dir_all(&old_app_ver).unwrap();
    fs::write(old_app_ver.join("VodianoyBase.exe"), b"MZ").unwrap();
    fs::write(
        legacy.join("state.json"),
        br#"{"apps":{"vodianoy-base":{"id":"vodianoy-base","current_version":"1.10.5","installed_versions":["1.10.5"],"entry":"VodianoyBase.exe","launch_args":"","pid":null}}}"#,
    )
    .unwrap();
    fs::write(
        legacy.join("config.json"),
        br#"{"registry_source":"https://example.com/registry.json","locale":"ru","mirror_dir":""}"#,
    )
    .unwrap();

    // Also simulate intermediate 0.5.2 app inside Artel/Launcher/apps/
    let mid_app = new_data.join("apps").join("tsarevna-cache").join("1.0.8");
    fs::create_dir_all(&mid_app).unwrap();
    fs::write(mid_app.join("cache.jar"), b"PK").unwrap();

    migrate_dirs(&legacy, &new_data, &new_apps);

    assert!(new_apps.join("vodianoy-base").join("1.10.5").join("VodianoyBase.exe").exists());
    assert!(new_apps.join("tsarevna-cache").join("1.0.8").join("cache.jar").exists());
    assert!(new_data.join("config.json").exists());
    let state_txt = fs::read_to_string(new_data.join("state.json")).unwrap();
    assert!(state_txt.contains("vodianoy-base"));
    assert!(!new_data.join("apps").exists());
    assert!(!legacy.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn merges_partial_app_dir_and_quarantines_corrupt_state() {
    let root = std::env::temp_dir().join(format!("artel-resilience-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let legacy = root.join("ArtelLauncher");
    let new_data = root.join("Artel").join("Launcher");
    let new_apps = root.join("Artel").join("Apps");

    fs::create_dir_all(new_apps.join("vodianoy-base").join("1.10.4")).unwrap();
    fs::write(new_apps.join("vodianoy-base").join("1.10.4").join("old.exe"), b"OLD").unwrap();
    fs::create_dir_all(legacy.join("apps").join("vodianoy-base").join("1.10.5")).unwrap();
    fs::write(legacy.join("apps").join("vodianoy-base").join("1.10.5").join("new.exe"), b"NEW").unwrap();

    migrate_dirs(&legacy, &new_data, &new_apps);
    assert!(new_apps.join("vodianoy-base").join("1.10.4").join("old.exe").exists());
    assert!(new_apps.join("vodianoy-base").join("1.10.5").join("new.exe").exists());

    fs::write(new_data.join("state.json"), b"{corrupt json").unwrap();
    let core = artel_core::LauncherCore::new_with_apps_dir(new_data.clone(), new_apps.clone());
    let st = core.load_state().unwrap();
    assert!(st.apps.is_empty());
    assert!(!new_data.join("state.json").exists());
    let quarantined = fs::read_dir(&new_data)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("state.json.corrupt-"));
    assert!(quarantined);

    let _ = fs::remove_dir_all(&root);
}
