use artel_core::{
    AppEntry, Artifact, ArtifactType, LauncherConfig, LauncherCore, Registry, RuntimeKind,
    VersionEntry,
};
use std::fs;

#[test]
fn offline_mirror_export_load_and_install_verifies_sha256() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let root = std::env::temp_dir().join(format!("artel-mirror-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let src_dir = root.join("upstream");
    let mirror_dir = root.join("mirror");
    let client_dir = root.join("client");
    fs::create_dir_all(&src_dir).unwrap();

    let payload_path = src_dir.join("demo-1.0.0.jar");
    fs::write(&payload_path, b"hello-offline-artel").unwrap();

    let upstream = Registry {
        schema_version: 1,
        generated_at: "2026-12-22T10:00:00Z".to_string(),
        apps: vec![AppEntry {
            id: "demo-app".to_string(),
            name: "DemoApp".to_string(),
            tagline: "Test app".to_string(),
            description: None,
            features: vec![],
            screenshots: vec![],
            repo: "artel-oss/demo".to_string(),
            runtime: RuntimeKind::Jvm,
            preserve_files: vec![],
            default_args: vec![],
            health_url: None,
            icon: None,
            versions: vec![VersionEntry {
                version: "1.0.0".to_string(),
                released_at: "2026-12-22T10:00:00Z".to_string(),
                notes: "Initial".to_string(),
                artifacts: vec![Artifact {
                    os: "any".to_string(),
                    arch: "any".to_string(),
                    kind: ArtifactType::Jar,
                    url: payload_path.to_string_lossy().to_string(),
                    sha256: None,
                    size: 19,
                    entry: "demo.jar".to_string(),
                }],
            }],
        }],
    };

    let core = LauncherCore::new(client_dir.clone());
    let report = rt
        .block_on(core.export_mirror(&upstream, &mirror_dir, true, false, |_, _, _| {}))
        .unwrap();
    assert_eq!(report.apps_exported, 1);
    assert_eq!(report.artifacts_exported, 1);

    // Config save/load roundtrip
    let cfg = LauncherConfig {
        registry_source: mirror_dir.to_string_lossy().to_string(),
        locale: "auto".to_string(),
        mirror_dir: String::new(),
    };
    core.save_config(&cfg).unwrap();
    let loaded_cfg = core.load_config().unwrap();
    assert_eq!(loaded_cfg.registry_source, cfg.registry_source);

    // Load from local mirror and install (verifies computed SHA-256)
    let (mirrored_reg, source) = rt
        .block_on(core.load_registry_from_source(&loaded_cfg.registry_source))
        .unwrap();
    assert_eq!(source, "local-mirror");
    let app = &mirrored_reg.apps[0];
    let sha = app.versions[0].artifacts[0].sha256.as_ref().unwrap();
    assert_eq!(sha.len(), 64);

    let installed = rt.block_on(core.install_version(app, "1.0.0")).unwrap();
    let installed_file = core
        .version_dir(&installed.id, &installed.current_version)
        .join(&installed.entry);
    assert!(installed_file.exists());
    assert_eq!(fs::read(&installed_file).unwrap(), b"hello-offline-artel");

    let _ = fs::remove_dir_all(&root);
}
