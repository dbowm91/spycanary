#![forbid(unsafe_code)]

mod components;
mod review;

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const SCHEMA: u32 = 1;
const RULESET: &str = "2026-12-31.1";
const MAX_REPORT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Limits {
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_entries: usize,
    max_depth: usize,
    max_evidence_per_rule: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_total_bytes: 1024 * 1024 * 1024,
            max_entries: 20_000,
            max_depth: 32,
            max_evidence_per_rule: 8,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Provenance {
    artifact_id: String,
    version: String,
    source_url: Option<String>,
    archive_sha256: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Evidence {
    offset: usize,
    length: usize,
    marker_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Finding {
    rule_id: String,
    category: String,
    kind: String,
    evidence: Vec<Evidence>,
    detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Entry {
    path: String,
    size: u64,
    sha256: String,
    format: String,
    entropy_millibits: u32,
    findings: Vec<Finding>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Skip {
    path: String,
    reason: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Coverage {
    complete: bool,
    scanned_files: usize,
    scanned_bytes: u64,
    skipped: Vec<Skip>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Assessment {
    static_only: bool,
    runtime_behavior: String,
    conclusion: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Report {
    schema_version: u32,
    scanner_version: String,
    ruleset_version: String,
    provenance: Provenance,
    limits: Limits,
    coverage: Coverage,
    files: Vec<Entry>,
    assessment: Assessment,
}

struct Indicator {
    pattern: &'static str,
    marker: &'static str,
    rule: &'static str,
    category: &'static str,
    detail: &'static str,
}
const INDICATORS: &[Indicator] = &[
    Indicator { pattern: "Umber Finch", marker: "umber_finch_literal", rule: "case.umber-finch.literal", category: "case_indicator", detail: "Case-name literal; a string match does not identify implementation or intent." },
    Indicator { pattern: "umber_finch", marker: "umber_finch_identifier", rule: "case.umber-finch.literal", category: "case_indicator", detail: "Case-name literal; a string match does not identify implementation or intent." },
    Indicator { pattern: "Glistening Summit", marker: "glistening_summit_literal", rule: "case.glistening-summit.literal", category: "case_indicator", detail: "Separate case-name string; does not establish shared code or behavior." },
    Indicator { pattern: "ptrace", marker: "ptrace", rule: "capability.antianalysis.api", category: "anti_analysis", detail: "Debugger/process inspection API reference; legitimate uses are possible." },
    Indicator { pattern: "IsDebuggerPresent", marker: "is_debugger_present", rule: "capability.antianalysis.api", category: "anti_analysis", detail: "Debugger/process inspection API reference; legitimate uses are possible." },
    Indicator { pattern: "TracerPid", marker: "tracer_pid", rule: "capability.antianalysis.api", category: "anti_analysis", detail: "Debugger/process inspection API reference; legitimate uses are possible." },
    Indicator { pattern: "process.env.CI", marker: "ci_environment", rule: "capability.environment.analysis", category: "anti_analysis", detail: "CI environment reference; does not establish behavior on CI." },
    Indicator { pattern: "NODE_ENV", marker: "node_environment", rule: "capability.environment.analysis", category: "anti_analysis", detail: "CI environment reference; does not establish behavior on CI." },
    Indicator { pattern: "opentelemetry", marker: "opentelemetry", rule: "capability.telemetry.api", category: "telemetry", detail: "Telemetry library or API reference, not observed collection or transfer." },
    Indicator { pattern: "captureException", marker: "capture_exception", rule: "capability.telemetry.api", category: "telemetry", detail: "Telemetry library or API reference, not observed collection or transfer." },
    Indicator { pattern: "sentry.io", marker: "sentry_domain", rule: "capability.telemetry.api", category: "telemetry", detail: "Telemetry library or API reference, not observed collection or transfer." },
    Indicator { pattern: "performance.now", marker: "performance_now", rule: "capability.performance.api", category: "performance", detail: "Timing API reference; no observed use or fingerprint." },
    Indicator { pattern: "process.hrtime", marker: "process_hrtime", rule: "capability.performance.api", category: "performance", detail: "Timing API reference; no observed use or fingerprint." },
    Indicator { pattern: "navigator.hardwareConcurrency", marker: "hardware_concurrency", rule: "capability.fingerprint.api", category: "fingerprint", detail: "Environment/hardware API string; collection and transfer are untested." },
    Indicator { pattern: "machineId", marker: "machine_id", rule: "capability.fingerprint.api", category: "fingerprint", detail: "Environment/hardware API string; collection and transfer are untested." },
    Indicator { pattern: "os.hostname", marker: "os_hostname", rule: "capability.fingerprint.api", category: "fingerprint", detail: "Environment/hardware API string; collection and transfer are untested." },
    Indicator { pattern: "\u{200b}", marker: "zero_width_space", rule: "marker.unicode.invisible", category: "unicode", detail: "Invisible or bidi Unicode code point represented as UTF-8 bytes; not necessarily hidden code." },
    Indicator { pattern: "\u{200d}", marker: "zero_width_joiner", rule: "marker.unicode.invisible", category: "unicode", detail: "Invisible or bidi Unicode code point represented as UTF-8 bytes; not necessarily hidden code." },
    Indicator { pattern: "\u{202e}", marker: "right_to_left_override", rule: "marker.unicode.invisible", category: "unicode", detail: "Invisible or bidi Unicode code point represented as UTF-8 bytes; not necessarily hidden code." },
    Indicator { pattern: "\u{2066}", marker: "left_to_right_isolate", rule: "marker.unicode.invisible", category: "unicode", detail: "Invisible or bidi Unicode code point represented as UTF-8 bytes; not necessarily hidden code." },
];

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn entropy(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let h: f64 = counts
        .iter()
        .filter(|&&n| n != 0)
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum();
    (h * 1000.0).round() as u32
}
fn format_of(bytes: &[u8], path: &str) -> &'static str {
    if bytes.starts_with(b"\x7fELF") {
        "elf"
    } else if bytes.starts_with(b"MZ") {
        "pe_candidate"
    } else if bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || bytes.starts_with(&[0xbe, 0xba, 0xfe, 0xca])
    {
        "macho_candidate"
    } else if bytes.starts_with(b"\x1f\x8b")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"\xfd7zXZ\x00")
        || bytes.starts_with(b"\x28\xb5\x2f\xfd")
        || bytes.starts_with(b"7z\xbc\xaf\x27\x1c")
        || bytes.get(257..262) == Some(b"ustar")
        || path.ends_with(".asar")
        || [
            ".tar", ".tgz", ".zip", ".gz", ".xz", ".zst", ".bz2", ".7z", ".rar",
        ]
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        "archive"
    } else if bytes.starts_with(b"\0asm") {
        "wasm"
    } else if std::str::from_utf8(bytes).is_ok() {
        "utf8"
    } else {
        "binary"
    }
}
fn findings(bytes: &[u8], matcher: &AhoCorasick, max: usize, h: u32, format: &str) -> Vec<Finding> {
    let mut result = BTreeMap::<String, Finding>::new();
    for m in matcher.find_overlapping_iter(bytes) {
        let rule = &INDICATORS[m.pattern().as_usize()];
        let f = result.entry(rule.rule.into()).or_insert_with(|| Finding {
            rule_id: rule.rule.into(),
            category: rule.category.into(),
            kind: "static_indicator".into(),
            evidence: Vec::new(),
            detail: rule.detail.into(),
        });
        if f.evidence.len() < max {
            f.evidence.push(Evidence {
                offset: m.start(),
                length: m.len(),
                marker_id: rule.marker.into(),
            });
        }
    }
    let cluster = [
        "capability.antianalysis.api",
        "capability.environment.analysis",
        "capability.fingerprint.api",
        "capability.telemetry.api",
    ];
    if result.contains_key(cluster[0])
        && cluster[1..]
            .iter()
            .filter(|id| result.contains_key(**id))
            .count()
            >= 2
    {
        let evidence = cluster
            .iter()
            .filter_map(|id| result.get(*id).and_then(|f| f.evidence.first().cloned()))
            .take(max)
            .collect();
        result.insert("heuristic.analysis-fingerprint-telemetry-cluster".into(), Finding {
            rule_id: "heuristic.analysis-fingerprint-telemetry-cluster".into(), category:"cooccurrence".into(), kind:"heuristic".into(), evidence,
            detail:"Multiple analysis/environment/telemetry markers in one file; no causal or control-flow relationship established.".into()
        });
    }
    if bytes.len() >= 4096 && h >= 7500 && format != "archive" {
        result.insert("heuristic.opaque.high-entropy".into(), Finding { rule_id:"heuristic.opaque.high-entropy".into(),
            category:"opaque".into(), kind:"heuristic".into(), evidence:vec![Evidence { offset:0,length:bytes.len(),marker_id:"whole_file_entropy".into() }],
            detail:"Whole-file entropy >=7.5 bits/byte; compression, media and encryption can look the same.".into() });
    }
    let mut start = 0;
    let mut opaque = Vec::new();
    for i in 0..=bytes.len() {
        if i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || b"+/_-=".contains(&bytes[i])) {
            continue;
        }
        if i - start >= 4096 && opaque.len() < max && entropy(&bytes[start..i]) >= 5500 {
            opaque.push(Evidence {
                offset: start,
                length: i - start,
                marker_id: "encoded_like_run".into(),
            });
        }
        start = i + 1;
    }
    if !opaque.is_empty() {
        result.insert(
            "heuristic.opaque.encoded-run".into(),
            Finding {
                rule_id: "heuristic.opaque.encoded-run".into(),
                category: "opaque".into(),
                kind: "heuristic".into(),
                evidence: opaque,
                detail: "Long, high-entropy encoded-looking token; not decoded or executed.".into(),
            },
        );
    }
    result.into_values().collect()
}

fn analyze_entry(relative: &str, bytes: &[u8], matcher: &AhoCorasick, max: usize) -> Entry {
    let format = format_of(bytes, relative);
    let h = entropy(bytes);
    let mut findings = findings(bytes, matcher, max, h, format);
    let sha256 = digest(bytes);
    if sha256 == "141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429" {
        findings.push(Finding {
            rule_id: "case.umber-finch.payload-sha256".into(),
            category: "case_indicator".into(), kind: "static_indicator".into(),
            evidence: vec![Evidence {offset:0,length:bytes.len(),marker_id:"objective_see_payload_sha256".into()}],
            detail: "Exact whole-file SHA256 of payload reported by Objective-See; static identity only.".into()
        });
        findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    }
    Entry {
        path: relative.into(),
        size: bytes.len() as u64,
        sha256,
        format: format.into(),
        entropy_millibits: h,
        findings,
    }
}

struct Scanner {
    limits: Limits,
    files: Vec<Entry>,
    skipped: Vec<Skip>,
    entries: usize,
    bytes: u64,
    matcher: AhoCorasick,
}
impl Scanner {
    fn skip(&mut self, path: &str, reason: &str) {
        self.skipped.push(Skip {
            path: path.into(),
            reason: reason.into(),
        });
    }
    fn visit(&mut self, path: &Path, relative: &str, depth: usize) {
        if self.entries >= self.limits.max_entries {
            self.skip(relative, "entry_limit");
            return;
        }
        self.entries += 1;
        if depth > self.limits.max_depth {
            self.skip(relative, "depth_limit");
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            self.skip(relative, "metadata_error");
            return;
        };
        if meta.file_type().is_symlink() {
            self.skip(relative, "symlink");
            return;
        }
        if meta.is_dir() {
            let Ok(children) = fs::read_dir(path) else {
                self.skip(relative, "directory_error");
                return;
            };
            let mut paths = Vec::new();
            let left = self.limits.max_entries.saturating_sub(self.entries);
            for child in children {
                if paths.len() >= left {
                    self.skip(relative, "entry_limit");
                    return;
                }
                let Ok(child) = child else {
                    self.skip(relative, "directory_error");
                    return;
                };
                paths.push(child.path());
            }
            paths.sort();
            for child in paths {
                if self.entries >= self.limits.max_entries {
                    self.skip(relative, "entry_limit");
                    break;
                }
                let Some(name) = child.file_name().and_then(|name| name.to_str()) else {
                    self.entries += 1;
                    self.skip(relative, "non_utf8_path");
                    continue;
                };
                if !valid_relpath(name) {
                    self.entries += 1;
                    self.skip(relative, "unsafe_path_encoding");
                    continue;
                }
                let name = if relative == "." {
                    name.into()
                } else {
                    format!("{relative}/{name}")
                };
                self.visit(&child, &name, depth + 1);
            }
        } else if meta.is_file() {
            if meta.len() > self.limits.max_file_bytes {
                self.skip(relative, "file_size_limit");
                return;
            }
            if meta.len() > self.limits.max_total_bytes.saturating_sub(self.bytes) {
                self.skip(relative, "total_size_limit");
                return;
            }
            let Ok(file) = fs::File::open(path) else {
                self.skip(relative, "read_error");
                return;
            };
            if !file
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() == meta.len())
            {
                self.skip(relative, "changed_input");
                return;
            }
            let mut bytes = Vec::new();
            if file.take(meta.len() + 1).read_to_end(&mut bytes).is_err() {
                self.skip(relative, "read_error");
                return;
            }
            if bytes.len() as u64 != meta.len() {
                self.skip(relative, "changed_input");
                return;
            }
            self.bytes += bytes.len() as u64;
            let entry = analyze_entry(
                relative,
                &bytes,
                &self.matcher,
                self.limits.max_evidence_per_rule,
            );
            if entry.format == "archive" {
                self.skip(relative, "archive_not_expanded");
            }
            self.files.push(entry);
        } else {
            self.skip(relative, "special_file");
        }
    }
}
fn scan(path: &Path, provenance: Provenance, limits: Limits) -> Result<Report, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "input unavailable".to_owned())?;
    if meta.file_type().is_symlink() || !meta.is_dir() && !meta.is_file() {
        return Err("root must be a regular file or directory, not a symlink".into());
    }
    let matcher =
        AhoCorasick::new(INDICATORS.iter().map(|x| x.pattern)).map_err(|_| "invalid ruleset")?;
    let mut scanner = Scanner {
        limits: limits.clone(),
        files: Vec::new(),
        skipped: Vec::new(),
        entries: 0,
        bytes: 0,
        matcher,
    };
    let name = if meta.is_dir() {
        "."
    } else {
        path.file_name()
            .and_then(|p| p.to_str())
            .filter(|p| valid_relpath(p))
            .ok_or("invalid root filename")?
    };
    scanner.visit(path, name, 0);
    scanner.files.sort_by(|a, b| a.path.cmp(&b.path));
    scanner
        .skipped
        .sort_by(|a, b| (&a.path, &a.reason).cmp(&(&b.path, &b.reason)));
    Ok(Report {
        schema_version: SCHEMA,
        scanner_version: env!("CARGO_PKG_VERSION").into(),
        ruleset_version: RULESET.into(),
        provenance,
        limits,
        coverage: Coverage {
            complete: scanner.skipped.is_empty(),
            scanned_files: scanner.files.len(),
            scanned_bytes: scanner.bytes,
            skipped: scanner.skipped,
        },
        files: scanner.files,
        assessment: Assessment {
            static_only: true,
            runtime_behavior: "untested".into(),
            conclusion: "not_a_spyware_verdict".into(),
        },
    })
}

#[derive(Serialize)]
struct Change {
    path: String,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    added_rules: Vec<String>,
    removed_rules: Vec<String>,
}
#[derive(Serialize)]
struct Diff {
    schema_version: u32,
    comparable: bool,
    caveats: Vec<String>,
    unchanged_files: usize,
    changes: Vec<Change>,
}
fn diff(old: &Report, new: &Report) -> Diff {
    let mut caveats = Vec::new();
    if old.ruleset_version != new.ruleset_version || old.scanner_version != new.scanner_version {
        caveats.push("scanner_or_ruleset_changed".into());
    }
    if old.limits != new.limits {
        caveats.push("limits_changed".into());
    }
    if !old.coverage.complete || !new.coverage.complete {
        caveats.push("incomplete_coverage".into());
    }
    if old.provenance.artifact_id != new.provenance.artifact_id {
        caveats.push("artifact_id_changed".into());
    }
    let a: BTreeMap<_, _> = old.files.iter().map(|f| (&f.path, f)).collect();
    let b: BTreeMap<_, _> = new.files.iter().map(|f| (&f.path, f)).collect();
    let all: BTreeSet<_> = a.keys().chain(b.keys()).copied().collect();
    let mut changes = Vec::new();
    let mut unchanged = 0;
    for p in all {
        let before = a.get(p).copied();
        let after = b.get(p).copied();
        if before == after {
            unchanged += 1;
            continue;
        }
        let ar: BTreeSet<_> = before
            .into_iter()
            .flat_map(|f| f.findings.iter().map(|r| r.rule_id.clone()))
            .collect();
        let br: BTreeSet<_> = after
            .into_iter()
            .flat_map(|f| f.findings.iter().map(|r| r.rule_id.clone()))
            .collect();
        changes.push(Change {
            path: p.clone(),
            before_sha256: before.map(|f| f.sha256.clone()),
            after_sha256: after.map(|f| f.sha256.clone()),
            added_rules: br.difference(&ar).cloned().collect(),
            removed_rules: ar.difference(&br).cloned().collect(),
        });
    }
    Diff {
        schema_version: SCHEMA,
        comparable: caveats.is_empty(),
        caveats,
        unchanged_files: unchanged,
        changes,
    }
}
fn load_report(p: &Path) -> Result<Report, String> {
    let file = fs::File::open(p).map_err(|_| "report unavailable")?;
    let mut bytes = Vec::new();
    file.take(MAX_REPORT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "report read failed")?;
    if bytes.len() as u64 > MAX_REPORT {
        return Err("report size limit".into());
    }
    let report: Report = serde_json::from_slice(&bytes).map_err(|_| "invalid report JSON")?;
    if report.schema_version != SCHEMA {
        return Err("unsupported schema".into());
    }
    if report.files.iter().any(|f| !valid_relpath(&f.path))
        || report.files.windows(2).any(|w| w[0].path >= w[1].path)
    {
        return Err("invalid or duplicate report paths".into());
    }
    Ok(report)
}
fn valid_relpath(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != ".." && !p.contains(':'))
}
fn print_json(value: &impl Serialize) -> Result<(), String> {
    serde_json::to_writer_pretty(io::stdout().lock(), value).map_err(|_| "report output failed")?;
    println!();
    Ok(())
}
fn metadata(value: String) -> Result<String, String> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@/+ ".contains(&b))
    {
        return Err("invalid artifact metadata".into());
    }
    Ok(value)
}
fn url(value: String) -> Result<String, String> {
    let authority = value
        .strip_prefix("https://")
        .and_then(|s| s.split('/').next())
        .ok_or("source URL must use HTTPS")?;
    if authority.is_empty()
        || value.len() > 2048
        || authority.contains('@')
        || value.contains(['?', '#', '\\'])
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(
            "source URL must not contain credentials, query, fragment or whitespace".into(),
        );
    }
    Ok(value)
}
fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("scan")=>{
            let path=PathBuf::from(args.next().ok_or("missing scan path")?);
            let mut p=Provenance{artifact_id:"unspecified".into(),version:"unspecified".into(),source_url:None,archive_sha256:None};
            let mut l=Limits::default();
            let mut seen=BTreeSet::new();
            while let Some(flag)=args.next() {
                if !seen.insert(flag.clone()) {return Err("duplicate option".into());}
                let v=args.next().ok_or("missing option value")?;
                match flag.as_str() {
                    "--artifact-id"=>p.artifact_id=metadata(v)?,
                    "--version"=>p.version=metadata(v)?,
                    "--source-url"=>p.source_url=Some(url(v)?),
                    "--archive-sha256"=>{
                        if v.len()!=64 || !v.bytes().all(|b|b.is_ascii_hexdigit()) {return Err("invalid archive SHA256".into());}
                        p.archive_sha256=Some(v.to_ascii_lowercase());
                    }
                    "--max-file-bytes"=>l.max_file_bytes=v.parse::<u64>().ok().filter(|&n|n>0&&n<=l.max_file_bytes).ok_or("invalid file limit")?,
                    "--max-total-bytes"=>l.max_total_bytes=v.parse::<u64>().ok().filter(|&n|n>0&&n<=l.max_total_bytes).ok_or("invalid total limit")?,
                    "--max-entries"=>l.max_entries=v.parse::<usize>().ok().filter(|&n|n>0&&n<=l.max_entries).ok_or("invalid entry limit")?,
                    "--max-depth"=>l.max_depth=v.parse::<usize>().ok().filter(|&n|n<=l.max_depth).ok_or("invalid depth limit")?,
                    _=>return Err("unknown scan option".into())
                }
            }
            print_json(&scan(&path,p,l)?)
        }
        Some("components") => components::run(args),
        Some("review") => review::run(args),
        Some("diff")=>{
            let old=PathBuf::from(args.next().ok_or("missing old report")?);
            let new=PathBuf::from(args.next().ok_or("missing new report")?);
            if args.next().is_some() { return Err("unexpected diff argument".into()); }
            print_json(&diff(&load_report(&old)?,&load_report(&new)?))
        }
        _=>Err("usage: spycanary scan PATH [--artifact-id ID --version VERSION --source-url HTTPS_URL --archive-sha256 HEX] | components FILE [--max-file-bytes N] | diff OLD NEW | review export ARCHIVE REPORT RECEIPT | review validate PACKET RESULT".into())
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("spycanary: {e}");
        std::process::exit(2);
    }
}
