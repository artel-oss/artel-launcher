use artel_core::{
    AppEntry, Artifact, ArtifactType, LauncherCore, Registry, RuntimeKind, VersionEntry,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn spawn_counting_server(files: HashMap<String, Vec<u8>>) -> (String, Arc<Mutex<HashMap<String, usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let counts_bg = counts.clone();

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 2048];
            let Ok(n) = s.read(&mut buf) else { continue };
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            if let Some(body) = files.get(&path) {
                *counts_bg.lock().unwrap().entry(path).or_insert(0) += 1;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
            } else {
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        }
    });

    (format!("http://{addr}"), counts)
}

#[test]
fn mirror_all_versions_skips_valid_and_redownloads_corrupt_or_truncated() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
    let v1_bytes = b"hello-vodianoy-v1-payload".to_vec();
    let v2_bytes = b"hello-vodianoy-v2-payload".to_vec();
    let v1_sha = sha256_hex(&v1_bytes);
    let v2_sha = sha256_hex(&v2_bytes);

    let mut files = HashMap::new();
    files.insert("/v1.zip".to_string(), v1_bytes.clone());
    files.insert("/v2.zip".to_string(), v2_bytes.clone());
    let (base, counts) = spawn_counting_server(files);

    let reg = Registry {
        schema_version: 1,
        generated_at: "2026-12-24T00:00:00Z".to_string(),
        apps: vec![AppEntry {
            id: "demo-app".to_string(),
            name: "Demo".to_string(),
            tagline: "Demo app".to_string(),
            description: None,
            features: vec![],
            screenshots: vec![],
            repo: "artel-oss/demo".to_string(),
            runtime: RuntimeKind::Native,
            preserve_files: vec![],
            default_args: vec![],
            health_url: None,
            icon: None,
            versions: vec![
                VersionEntry {
                    version: "2.0.0".to_string(),
                    released_at: "2026-12-24T00:00:00Z".to_string(),
                    notes: String::new(),
                    artifacts: vec![Artifact {
                        os: "windows".to_string(),
                        arch: "x64".to_string(),
                        kind: ArtifactType::Zip,
                        url: format!("{base}/v2.zip"),
                        sha256: Some(v2_sha.clone()),
                        size: v2_bytes.len() as u64,
                        entry: "demo.exe".to_string(),
                    }],
                },
                VersionEntry {
                    version: "1.0.0".to_string(),
                    released_at: "2026-12-23T00:00:00Z".to_string(),
                    notes: String::new(),
                    artifacts: vec![Artifact {
                        os: "windows".to_string(),
                        arch: "x64".to_string(),
                        kind: ArtifactType::Zip,
                        url: format!("{base}/v1.zip"),
                        sha256: Some(v1_sha.clone()),
                        size: v1_bytes.len() as u64,
                        entry: "demo.exe".to_string(),
                    }],
                },
            ],
        }],
    };

    let root = std::env::temp_dir().join(format!("artel-mirror-dedup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let mirror_dir = root.join("mirror");
    let core = LauncherCore::new(data_dir);

    // Run 1: downloads BOTH versions (latest_only = false)
    core.export_mirror_cancellable(&reg, &mirror_dir, false, false, None, |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(counts.lock().unwrap().get("/v1.zip").copied().unwrap_or(0), 1);
    assert_eq!(counts.lock().unwrap().get("/v2.zip").copied().unwrap_or(0), 1);

    // Run 2: skips BOTH (0 extra downloads)
    core.export_mirror_cancellable(&reg, &mirror_dir, false, false, None, |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(counts.lock().unwrap().get("/v1.zip").copied().unwrap_or(0), 1);
    assert_eq!(counts.lock().unwrap().get("/v2.zip").copied().unwrap_or(0), 1);

    // Truncate v1 on disk -> Run 3 re-downloads ONLY v1
    let v1_path = mirror_dir.join("artifacts/demo-app/1.0.0/v1.zip");
    fs::write(&v1_path, b"short").unwrap();
    core.export_mirror_cancellable(&reg, &mirror_dir, false, false, None, |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(counts.lock().unwrap().get("/v1.zip").copied().unwrap_or(0), 2);
    assert_eq!(counts.lock().unwrap().get("/v2.zip").copied().unwrap_or(0), 1);
    assert_eq!(fs::read(&v1_path).unwrap(), v1_bytes);

    // Corrupt v2 with SAME length and drop cached registry.json -> Run 4 hashes disk,
    // detects SHA-256 mismatch against upstream art.sha256, and re-downloads ONLY v2.
    let v2_path = mirror_dir.join("artifacts/demo-app/2.0.0/v2.zip");
    let mut bad_v2 = v2_bytes.clone();
    bad_v2[0] ^= 0xFF;
    fs::write(&v2_path, &bad_v2).unwrap();
    let _ = fs::remove_file(mirror_dir.join("registry.json"));
    core.export_mirror_cancellable(&reg, &mirror_dir, false, false, None, |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(counts.lock().unwrap().get("/v1.zip").copied().unwrap_or(0), 2);
    assert_eq!(counts.lock().unwrap().get("/v2.zip").copied().unwrap_or(0), 2);
    assert_eq!(fs::read(&v2_path).unwrap(), v2_bytes);

    let _ = fs::remove_dir_all(&root);
    });
}

#[test]
fn mirror_skips_failed_artifact_and_reports_it() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let ok_bytes = b"good-artifact-bytes".to_vec();
        let ok_sha = sha256_hex(&ok_bytes);
        let mut files = HashMap::new();
        files.insert("/ok.zip".to_string(), ok_bytes.clone());
        let (base, counts) = spawn_counting_server(files);

        let reg = Registry {
            schema_version: 1,
            generated_at: "2026-12-24T00:00:00Z".to_string(),
            apps: vec![AppEntry {
                id: "demo-app".to_string(),
                name: "Demo".to_string(),
                tagline: "Demo app".to_string(),
                description: None,
                features: vec![],
                screenshots: vec![],
                repo: "artel-oss/demo".to_string(),
                runtime: RuntimeKind::Native,
                preserve_files: vec![],
                default_args: vec![],
                health_url: None,
                icon: None,
                versions: vec![
                    VersionEntry {
                        version: "2.0.0".to_string(),
                        released_at: "2026-12-24T00:00:00Z".to_string(),
                        notes: String::new(),
                        artifacts: vec![Artifact {
                            os: "windows".to_string(),
                            arch: "x64".to_string(),
                            kind: ArtifactType::Zip,
                            url: format!("{base}/missing.zip"),
                            sha256: None,
                            size: 0,
                            entry: "demo.exe".to_string(),
                        }],
                    },
                    VersionEntry {
                        version: "1.0.0".to_string(),
                        released_at: "2026-12-23T00:00:00Z".to_string(),
                        notes: String::new(),
                        artifacts: vec![Artifact {
                            os: "windows".to_string(),
                            arch: "x64".to_string(),
                            kind: ArtifactType::Zip,
                            url: format!("{base}/ok.zip"),
                            sha256: Some(ok_sha),
                            size: ok_bytes.len() as u64,
                            entry: "demo.exe".to_string(),
                        }],
                    },
                ],
            }],
        };

        let root = std::env::temp_dir().join(format!("artel-mirror-skip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let core = LauncherCore::new(root.join("data"));
        let mirror_dir = root.join("mirror");

        let rep = core
            .export_mirror_cancellable(&reg, &mirror_dir, false, false, None, |_, _, _| {})
            .await
            .unwrap();
        assert_eq!(rep.artifacts_exported, 1);
        assert!(
            rep.failed.iter().any(|f| f.contains("2.0.0")),
            "expected demo-app 2.0.0 failure in {:?}",
            rep.failed
        );
        assert_eq!(counts.lock().unwrap().get("/ok.zip").copied().unwrap_or(0), 1);

        let exported: Registry =
            serde_json::from_str(&fs::read_to_string(mirror_dir.join("registry.json")).unwrap())
                .unwrap();
        let v2 = exported.apps[0].versions.iter().find(|v| v.version == "2.0.0").unwrap();
        let v1 = exported.apps[0].versions.iter().find(|v| v.version == "1.0.0").unwrap();
        assert!(v2.artifacts.is_empty());
        assert_eq!(v1.artifacts.len(), 1);

        let _ = fs::remove_dir_all(&root);
    });
}
