use artel_core::LauncherCore;
use std::fs;

#[test]
fn storage_info_and_clear_staging_preserve_apps() {
    let root = std::env::temp_dir().join(format!("artel-storage-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let core = LauncherCore::new(root.clone());

    let app_ver = core.version_dir("demo-app", "1.0.0");
    fs::create_dir_all(&app_ver).unwrap();
    fs::write(app_ver.join("demo.bin"), vec![1u8; 2048]).unwrap();

    let staging = core.staging_dir();
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("partial.download"), vec![2u8; 4096]).unwrap();

    let info = core.storage_info().unwrap();
    assert_eq!(info.total_apps_bytes, 2048);
    assert_eq!(info.staging_bytes, 4096);
    assert_eq!(info.apps.len(), 1);
    assert_eq!(info.apps[0].id, "demo-app");
    assert_eq!(info.apps[0].versions, 1);

    let freed = core.clear_staging().unwrap();
    assert_eq!(freed, 4096);

    let after = core.storage_info().unwrap();
    assert_eq!(after.staging_bytes, 0);
    assert_eq!(after.total_apps_bytes, 2048);

    let _ = fs::remove_dir_all(&root);
}
