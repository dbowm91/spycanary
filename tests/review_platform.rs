#[cfg(not(unix))]
#[test]
fn review_input_fails_closed_on_unsupported_platform() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_spycanary"))
        .args([
            "review",
            "validate",
            "not-opened.json",
            "not-opened-result.json",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not yet supported on this platform"));
}
