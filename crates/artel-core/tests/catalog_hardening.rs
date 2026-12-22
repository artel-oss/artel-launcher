use artel_core::{
    validate_registry, AppEntry, Artifact, ArtifactType, LauncherCore, Registry, RuntimeKind,
    VersionEntry, MAX_REGISTRY_BYTES,
};
use std::fs;

fn sample_app(id: &str, version: &str, entry: &str, preserve_files: Vec<String>) -> AppEntry {
    AppEntry {
        id: id.to_string(),
        name: "Test".to_string(),
        tagline: "Test app".to_string(),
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
