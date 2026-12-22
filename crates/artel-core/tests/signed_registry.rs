use artel_core::{verify_registry_signature, ArtelError, LauncherCore};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use std::fs;

// Official minisign-verify test vector (Ed25519 prehashed)
const TEST_PUBKEY_B64: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
const TEST_SIG: &str = "untrusted comment: signature from minisign secret key
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=
trusted comment: timestamp:1633700835\tfile:test\tprehashed
wLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==";
const WRONG_PUBKEY_B64: &str = "RWQ3c29mS9+M8pA8YecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

#[test]
fn verifies_valid_minisign_signature() {
    assert!(verify_registry_signature(b"test", TEST_SIG, TEST_PUBKEY_B64).is_ok());
}

#[test]
fn verifies_base64_wrapped_tauri_style_key_and_sig() {
    let wrapped_pk = BASE64_STANDARD.encode(format!(
        "untrusted comment: minisign public key\n{TEST_PUBKEY_B64}\n"
    ));
    let wrapped_sig = BASE64_STANDARD.encode(TEST_SIG);
    assert!(verify_registry_signature(b"test", &wrapped_sig, &wrapped_pk).is_ok());
}

#[test]
fn rejects_tampered_payload_and_wrong_key() {
    let err = verify_registry_signature(b"tesT", TEST_SIG, TEST_PUBKEY_B64).unwrap_err();
    assert!(matches!(err, ArtelError::InvalidSignature(_)));

    let err_key = verify_registry_signature(b"test", TEST_SIG, WRONG_PUBKEY_B64).unwrap_err();
    assert!(matches!(err_key, ArtelError::InvalidSignature(_)));
}

#[test]
fn file_loader_enforces_signature_when_required_or_present() {
    let root = std::env::temp_dir().join(format!("artel-sig-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let core = LauncherCore::new(root.clone());

    let reg_path = root.join("registry.json");
    let valid_json = br#"{"schema_version":1,"generated_at":"2026-12-22T00:00:00Z","apps":[]}"#;
    fs::write(&reg_path, valid_json).unwrap();

    // Optional mode succeeds without .sig
    assert!(core
        .load_registry_file_verified(&reg_path, Some(TEST_PUBKEY_B64), false)
        .is_ok());

    // Required mode rejects missing .sig
    let err = core
        .load_registry_file_verified(&reg_path, Some(TEST_PUBKEY_B64), true)
        .unwrap_err();
    assert!(matches!(err, ArtelError::InvalidSignature(_)));

    // Present invalid .sig is rejected even before JSON parsing when payload is invalid JSON
    let sig_path = root.join("registry.json.sig");
    fs::write(&reg_path, b"{not json").unwrap();
    fs::write(&sig_path, TEST_SIG).unwrap();
    let err_tampered = core
        .load_registry_file_verified(&reg_path, Some(TEST_PUBKEY_B64), false)
        .unwrap_err();
    assert!(matches!(err_tampered, ArtelError::InvalidSignature(_)));

    let _ = fs::remove_dir_all(&root);
}
