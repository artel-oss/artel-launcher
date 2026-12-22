use artel_core::{LauncherCore, Registry};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const REGISTRY_URL: &str =
    "https://raw.githubusercontent.com/artel-oss/.github/main/registry/registry.json";

#[test]
#[ignore = "downloads real VodianoyBase release from GitHub"]
fn e2e_vodianoy_full_cycle() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let temp_dir = std::env::temp_dir().join(format!("artel-e2e-{}", std::process::id()));
    let core = LauncherCore::new(temp_dir.clone());

    // 1. Fetch remote registry
    let registry: Registry = rt.block_on(core.fetch_registry(REGISTRY_URL)).unwrap();
    assert!(!registry.apps.is_empty(), "registry must have apps");
    let app = registry
        .apps
        .iter()
        .find(|a| a.id == "vodianoy-base")
        .expect("vodianoy-base in registry");
    let ver = &app.versions[0].version;
    println!("[1] Registry OK: {} apps, target={} {}", registry.apps.len(), app.id, ver);

    // 2. Install with progress callbacks
    let mut events = 0usize;
    let mut max_downloaded = 0u64;
    let installed = rt
        .block_on(core.install_version_with_progress(app, ver, |done, total| {
            events += 1;
            if done > max_downloaded {
                max_downloaded = done;
            }
            if events == 1 || done == total {
                println!("[2] progress event #{events}: {done}/{total}");
            }
        }))
        .unwrap();
    assert!(events > 5, "expected multiple progress events, got {events}");
    assert!(max_downloaded > 10_000_000, "expected >10MB downloaded, got {max_downloaded}");

    let exe_path = core.version_dir(&app.id, &installed.current_version).join(&installed.entry);
    assert!(exe_path.exists(), "missing exe at {exe_path:?}");
    println!("[2] Install OK: events={events}, downloaded={max_downloaded}, exe={exe_path:?}");

    // 3. Launch app
    let pid = core.launch_app(&app.id, &app.default_args).unwrap();
    assert!(LauncherCore::is_pid_running(pid), "process {pid} should be running");
    println!("[3] Launch OK: PID={pid}");

    // 4. Wait for localhost:8765
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut reachable = false;
    while Instant::now() < deadline {
        if TcpStream::connect("127.0.0.1:8765").is_ok() {
            reachable = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    assert!(reachable, "localhost:8765 did not open within 20s");
    println!("[4] Health URL OK: http://127.0.0.1:8765 reachable");

    // 5. Stop app
    let stopped = core.stop_app(&app.id, Duration::from_secs(10)).unwrap();
    assert!(stopped, "stop_app should report true");
    std::thread::sleep(Duration::from_millis(500));
    assert!(!LauncherCore::is_pid_running(pid), "process {pid} should have exited");
    println!("[5] Stop OK: PID={pid} terminated");

    // 6. Uninstall app
    core.uninstall_app(&app.id).unwrap();
    assert!(!core.apps_dir().join(&app.id).exists(), "app dir should be deleted");
    let state = core.load_state().unwrap();
    assert!(!state.apps.contains_key(&app.id), "state should not contain app");
    println!("[6] Uninstall OK");

    let _ = std::fs::remove_dir_all(&temp_dir);
    println!("=== FULL E2E PASSED ===");
}
