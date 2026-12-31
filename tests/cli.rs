use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static SERIAL: AtomicUsize = AtomicUsize::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "spycanary-test-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cmd(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spycanary"))
        .args(args)
        .output()
        .unwrap()
}
fn scan(path: &Path, extra: &[&str]) -> (Vec<u8>, Value) {
    let mut a = vec![
        "scan",
        path.to_str().unwrap(),
        "--artifact-id",
        "fixture",
        "--version",
        "1.0",
    ];
    a.extend(extra);
    let out = cmd(&a);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = serde_json::from_slice(&out.stdout).unwrap();
    (out.stdout, v)
}
#[test]
fn deterministic_static_markers_and_diff() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (a, val) = scan(&root, &[]);
    assert_eq!(a, scan(&root, &[]).0);
    assert_eq!(val["coverage"]["complete"], true);
    assert_eq!(val["coverage"]["scanned_files"], 2);
    assert_eq!(val["files"][0]["findings"].as_array().unwrap().len(), 0);
    let findings = val["files"][1]["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f["rule_id"] == "case.umber-finch.literal"));
    assert!(findings.iter().any(|f| f["rule_id"]
        == "heuristic.analysis-fingerprint-telemetry-cluster"
        && f["kind"] == "heuristic"));
    assert!(findings
        .iter()
        .any(|f| f["rule_id"] == "marker.unicode.invisible"));
    assert_eq!(val["assessment"]["runtime_behavior"], "untested");
}
#[test]
fn actual_diff_added_removed_and_unchanged() {
    let s = Scratch::new();
    let p = s.0.join("input");
    fs::create_dir(&p).unwrap();
    fs::write(p.join("a"), "hello").unwrap();
    fs::write(p.join("b"), "ptrace").unwrap();
    let (first, _) = scan(&p, &[]);
    let old = s.0.join("old.json");
    let new = s.0.join("new.json");
    fs::write(&old, &first).unwrap();
    fs::write(&new, &first).unwrap();
    let args = ["diff", old.to_str().unwrap(), new.to_str().unwrap()];
    let same = cmd(&args);
    assert!(same.status.success());
    let same: Value = serde_json::from_slice(&same.stdout).unwrap();
    assert_eq!(same["unchanged_files"], 2);
    assert_eq!(same["changes"].as_array().unwrap().len(), 0);
    fs::write(p.join("a"), "hello").unwrap();
    fs::write(p.join("b"), "opentelemetry").unwrap();
    fs::write(p.join("c"), "new").unwrap();
    fs::write(&new, scan(&p, &[]).0).unwrap();
    let out = cmd(&args);
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["unchanged_files"], 1);
    assert_eq!(
        v["changes"][0]["added_rules"][0],
        "capability.telemetry.api"
    );
    assert_eq!(
        v["changes"][0]["removed_rules"][0],
        "capability.antianalysis.api"
    );
    assert_eq!(v["changes"][1]["path"], "c");
    assert_eq!(v["changes"][1]["before_sha256"], Value::Null);
    fs::write(&new, scan(&p, &["--max-entries", "1"]).0).unwrap();
    let out = cmd(&args);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["comparable"], false);
}
#[test]
fn bounded_coverage_archive_and_no_raw_content() {
    let s = Scratch::new();
    let p = s.0.join("input");
    fs::create_dir(&p).unwrap();
    fs::write(p.join("archive.zip"), b"PK\x03\x04abc").unwrap();
    fs::write(
        p.join("small"),
        b"captureException SECRET_TOKEN_DO_NOT_EXPORT <script>alert(1)</script>",
    )
    .unwrap();
    fs::write(p.join("large"), vec![b'x'; 500]).unwrap();
    let (out, v) = scan(&p, &["--max-file-bytes", "100"]);
    assert_eq!(v["coverage"]["complete"], false);
    let skips = v["coverage"]["skipped"].as_array().unwrap();
    assert!(skips.iter().any(|s| s["reason"] == "archive_not_expanded"));
    assert!(skips.iter().any(|s| s["reason"] == "file_size_limit"));
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("SECRET_TOKEN_DO_NOT_EXPORT"));
    assert!(!text.contains("<script>"));
    let (_, v) = scan(&p, &["--max-entries", "2"]);
    assert_eq!(v["coverage"]["complete"], false);
    assert_eq!(v["coverage"]["scanned_files"], 0);
    let (_, v) = scan(&p, &["--max-depth", "0"]);
    assert_eq!(v["coverage"]["complete"], false);
    assert_eq!(v["coverage"]["scanned_files"], 0);
    let (_, v) = scan(&p, &["--max-total-bytes", "8"]);
    assert_eq!(v["coverage"]["complete"], false);
    assert_eq!(v["coverage"]["scanned_bytes"], 7);
}
#[test]
fn opaque_fixture_and_archive_provenance() {
    let s = Scratch::new();
    let p = s.0.join("blob");
    let bytes: Vec<u8> = (0..8192).map(|i| (i % 256) as u8).collect();
    fs::write(&p, bytes).unwrap();
    let hex = "a".repeat(64);
    let (_, v) = scan(
        &p,
        &[
            "--source-url",
            "https://registry.npmjs.org/@vendor/pkg/-/pkg.tgz",
            "--archive-sha256",
            &hex,
        ],
    );
    assert_eq!(v["provenance"]["archive_sha256"], hex);
    assert!(v["files"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "heuristic.opaque.high-entropy"));
    assert!(!cmd(&[
        "scan",
        p.to_str().unwrap(),
        "--source-url",
        "https://user:password@example.org/file"
    ])
    .status
    .success());
}
#[cfg(unix)]
#[test]
fn refuses_symlinks() {
    use std::os::unix::fs::symlink;
    let s = Scratch::new();
    let p = s.0.join("input");
    fs::create_dir(&p).unwrap();
    let secret = s.0.join("outside");
    fs::write(&secret, "ptrace").unwrap();
    symlink(&secret, p.join("link")).unwrap();
    let (_, v) = scan(&p, &[]);
    assert_eq!(v["coverage"]["scanned_files"], 0);
    assert_eq!(v["coverage"]["skipped"][0]["reason"], "symlink");
    assert!(!cmd(&["scan", p.join("link").to_str().unwrap()])
        .status
        .success());
}
