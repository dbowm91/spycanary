use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir();
        loop {
            let path = root.join(format!(
                "spycanary-component-tests-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create scratch: {err}"),
            }
        }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(path: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spycanary"))
        .arg("components")
        .arg(path)
        .args(extra)
        .output()
        .unwrap()
}

fn report(path: &Path) -> Value {
    let output = run(path, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn elf_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 120];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes
}

fn pe_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 128 + 24 + 112 + 40];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
    bytes[128..132].copy_from_slice(b"PE\0\0");
    bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[134..136].copy_from_slice(&1u16.to_le_bytes());
    bytes[148..150].copy_from_slice(&112u16.to_le_bytes());
    bytes[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes
}

fn macho_fixture() -> Vec<u8> {
    let mut bytes = vec![0; 40];
    bytes[..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
    bytes[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
    bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&8u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&1u32.to_le_bytes());
    bytes[36..40].copy_from_slice(&8u32.to_le_bytes());
    bytes
}

#[test]
fn independently_locates_unlabelled_component_headers() {
    let root = Scratch::new();
    let fixtures = [
        ("elf64", elf_fixture(), 64),
        ("pe32_plus", pe_fixture(), 304),
        ("macho64", macho_fixture(), 32),
        ("wasm_v1", b"\0asm\x01\0\0\0".to_vec(), 8),
    ];
    let mut carrier = b"unstructured public fixture wrapper\n".to_vec();
    let mut expected = Vec::new();
    for (kind, data, span_length) in fixtures {
        carrier.extend_from_slice(&[0x88; 19]);
        let offset = carrier.len();
        carrier.extend_from_slice(&data);
        expected.push((kind, offset, span_length, sha(&data[..span_length])));
    }
    let a = root.file("one", &carrier);
    let b = root.file("two", &carrier);
    let output = report(&a);
    assert_eq!(output, report(&b));
    assert_eq!(output["input_sha256"], sha(&carrier));
    assert_eq!(output["input_bytes"], carrier.len());
    assert_eq!(output["runtime_behavior"], "untested");
    assert_eq!(output["conclusion"], "static_review_leads_only");
    assert!(!output
        .to_string()
        .contains("unstructured public fixture wrapper"));
    let candidates = output["header_candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), expected.len());
    for (candidate, (kind, offset, length, hash)) in candidates.iter().zip(expected) {
        assert_eq!(candidate["kind"], kind);
        assert_eq!(candidate["embedded"], true);
        assert_eq!(candidate["span"]["offset"], offset);
        assert_eq!(candidate["span"]["length"], length);
        assert_eq!(candidate["span"]["sha256"], hash);
    }
    let native = report(&root.file("native", &elf_fixture()));
    assert_eq!(native["header_candidates"][0]["embedded"], false);
}

#[test]
fn rejects_magic_only_and_out_of_bounds_header_tables() {
    let root = Scratch::new();
    let mut bytes = b"\x7fELF\x00\x00\x00MZ\0asm\x02\0\0\0".to_vec();
    let mut elf = elf_fixture();
    elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes.extend(elf);
    let mut pe = pe_fixture();
    pe[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend(pe);
    let mut macho = macho_fixture();
    macho[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend(macho);
    bytes.extend_from_slice(b"\x7fELF");
    let result = report(&root.file("decoys", &bytes));
    assert!(result["header_candidates"].as_array().unwrap().is_empty());
    assert_eq!(result["header_probe_limit_hit"], false);
}

#[test]
fn opaque_evidence_is_bounded_and_trailing_window_is_explicit() {
    let root = Scratch::new();
    let window: Vec<_> = (0u8..=255).cycle().take(4096).collect();
    let mut bytes = window.repeat(65);
    bytes.extend_from_slice(b"end");
    let result = report(&root.file("opaque", &bytes));
    assert_eq!(result["opaque_windows_examined"], 65);
    assert_eq!(result["trailing_unmeasured_bytes"], 3);
    assert_eq!(result["opaque_evidence_limit_hit"], true);
    let spans = result["opaque_windows"].as_array().unwrap();
    assert_eq!(spans.len(), 64);
    for (index, span) in spans.iter().enumerate() {
        assert_eq!(span["span"]["offset"], index * 4096);
        assert_eq!(span["span"]["length"], 4096);
        assert_eq!(span["span"]["sha256"], sha(&window));
        assert_eq!(span["entropy_millibits"], 8000);
    }
    let low = report(&root.file("not-opaque", &[0; 4096]));
    assert!(low["opaque_windows"].as_array().unwrap().is_empty());
}

#[test]
fn distinguishes_probe_budget_and_retained_header_budget() {
    let root = Scratch::new();
    let wasm = b"\0asm\x01\0\0\0";
    let many_headers = wasm.repeat(65);
    let output = report(&root.file("headers", &many_headers));
    assert_eq!(output["header_probes"], 65);
    assert_eq!(output["header_probe_limit_hit"], false);
    assert_eq!(output["header_evidence_limit_hit"], true);
    assert_eq!(output["header_candidates"].as_array().unwrap().len(), 64);

    let mut probes = b"MZ\0\0".repeat(4097);
    probes.extend_from_slice(wasm);
    let result = report(&root.file("probe-flood", &probes));
    assert_eq!(result["header_probe_limit_hit"], true);
    assert_eq!(result["header_probes"], 4096);
    assert_eq!(result["header_evidence_limit_hit"], false);
    assert!(result["header_candidates"].as_array().unwrap().is_empty());
}

#[test]
fn rejects_file_limit_and_unexpected_options_without_output() {
    let root = Scratch::new();
    let file = root.file("data", b"0123456789");
    for args in [
        vec!["--max-file-bytes", "9"],
        vec!["--max-file-bytes", "0"],
        vec!["--max-file-bytes", "536870913"],
        vec!["--max-file-bytes", "10", "--max-file-bytes", "10"],
        vec!["--unknown"],
    ] {
        let output = run(&file, &args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
    assert!(run(&file, &["--max-file-bytes", "10"]).status.success());
    assert!(!run(&root.0, &[]).status.success());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_input() {
    let root = Scratch::new();
    let file = root.file("data", b"content");
    let link = root.0.join("link");
    std::os::unix::fs::symlink(file, &link).unwrap();
    let output = run(&link, &[]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
