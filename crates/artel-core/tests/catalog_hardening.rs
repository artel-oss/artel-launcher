use artel_core::{
    app_user_data_dirs, is_safe_version, validate_app_entry, validate_registry, AppEntry, Artifact,
    ArtifactType, LauncherCore, Registry, RuntimeKind, VersionEntry, MAX_REGISTRY_BYTES,
};
use std::fs;

fn sample_app(id: &str, version: &str, entry: &str, preserve_files: Vec<String>) -> AppEntry {
    AppEntry {
        id: id.to_string(),
        name: "Test".to_string(),
        tagline: "Test app".to_string(),
        description: None,
        features: vec![],
        screenshots: vec![],
        repo: "artel-oss/test".to_string(),
        runtime: RuntimeKind::Native,
        preserve_files,
        default_args: vec![],
        health_url: None,
        icon: None,
        versions: vec![VersionEntry {
            version: version.to_string(),
            released_at: "2026-12-22T00:00:00Z".to_string(),
            notes: String::new(),
            artifacts: vec![Artifact {
                os: "windows".to_string(),
                arch: "x64".to_string(),
                kind: ArtifactType::Zip,
                url: "https://example.com/app.zip".to_string(),
                sha256: None,
                size: 10,
                entry: entry.to_string(),
            }],
        }],
    }
}

#[test]
fn accepts_valid_registry() {
    let reg = Registry {
        schema_version: 1,
        generated_at: "2026-12-22T00:00:00Z".to_string(),
        apps: vec![sample_app(
            "vodianoy-base",
            "1.10.5",
            "VodianoyBase/VodianoyBase.exe",
            vec!["pgvc-environments.json".to_string()],
        )],
    };
    assert!(validate_registry(&reg).is_ok());
}

#[test]
fn rejects_path_traversal_in_id_version_entry_and_preserve() {
    for bad in [
        sample_app("../evil", "1.0.0", "app.exe", vec![]),
        sample_app("good-app", "../1.0.0", "app.exe", vec![]),
        sample_app("good-app", "1.0.0", "../evil.exe", vec![]),
        sample_app("good-app", "1.0.0", "app.exe", vec!["../../secret".to_string()]),
    ] {
        let reg = Registry {
            schema_version: 1,
            generated_at: "2026-12-22T00:00:00Z".to_string(),
            apps: vec![bad],
        };
        assert!(validate_registry(&reg).is_err(), "expected invalid registry error");
    }
}

#[test]
fn rejects_oversized_registry_file() {
    let root = std::env::temp_dir().join(format!("artel-hardening-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let big = root.join("registry.json");
    fs::write(&big, vec![b' '; MAX_REGISTRY_BYTES + 1]).unwrap();
    let core = LauncherCore::new(root.clone());
    assert!(core.load_registry_file(&big).is_err());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn validates_version_urls_sha256_and_reserved_data_dirs() {
    assert!(is_safe_version("1.2.3-beta.1+build.4"));
    assert!(!is_safe_version(""));
    assert!(!is_safe_version("1.0..2"));
    assert!(!is_safe_version("1.0/2"));
    assert!(!is_safe_version("1.0 2"));

    let mut bad_health = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    bad_health.health_url = Some("file:///C:/Windows/win.ini".to_string());
    assert!(validate_app_entry(&bad_health).is_err());

    let mut bad_icon = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    bad_icon.icon = Some("http://insecure.example.com/icon.png".to_string());
    assert!(validate_app_entry(&bad_icon).is_err());

    let mut bad_sha = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    bad_sha.versions[0].artifacts[0].sha256 = Some("not-hex".to_string());
    assert!(validate_app_entry(&bad_sha).is_err());

    assert!(app_user_data_dirs("launcher", "Artel Launcher").is_empty());
    assert!(app_user_data_dirs("apps", "Artel Apps").is_empty());
    assert!(app_user_data_dirs("artel", "Artel").is_empty());
}

#[test]
fn rejects_ads_bad_artifact_url_and_remove_version_traversal() {
    assert!(!artel_core::is_safe_rel_path("app.exe:stream"));
    assert!(!artel_core::is_safe_rel_path("C:relative.exe"));

    let mut http_art = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    http_art.versions[0].artifacts[0].url = "http://evil.example.com/app.zip".to_string();
    assert!(validate_app_entry(&http_art).is_err());

    let mut unc_art = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    unc_art.versions[0].artifacts[0].url = r"\\evil\share\app.zip".to_string();
    assert!(validate_app_entry(&unc_art).is_err());

    let mut rel_art = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    rel_art.versions[0].artifacts[0].url = "artifacts/ok-app/1.0.0/app.zip".to_string();
    assert!(validate_app_entry(&rel_art).is_ok());

    let root = std::env::temp_dir().join(format!("artel-rm-trav-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let core = LauncherCore::new(root.clone());
    assert!(core.remove_app_version("ok-app", "../../secret").is_err());
    assert!(core.remove_app_version("../evil", "1.0.0").is_err());
    let _ = fs::remove_dir_all(&root);

    let mut rich = sample_app("ok-app", "1.0.0", "app.exe", vec![]);
    rich.description = Some("Long description".to_string());
    rich.features.push(artel_core::FeatureItem {
        title: "Offline sync".to_string(),
        description: "SQL bundles".to_string(),
    });
    rich.screenshots.push(artel_core::ScreenshotItem {
        url: "https://example.com/screen.png".to_string(),
        caption: "Main view".to_string(),
    });
    assert!(validate_app_entry(&rich).is_ok());
    rich.screenshots[0].url = "http://insecure.example.com/screen.png".to_string();
    assert!(validate_app_entry(&rich).is_err());
}
