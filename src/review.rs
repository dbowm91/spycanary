use super::{
    analyze_entry, digest, valid_relpath, Limits, Report, INDICATORS, MAX_REPORT, RULESET, SCHEMA,
};
use aho_corasick::AhoCorasick;
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

const POLICY: &str = "metadata-only-v1";
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_PACKET: usize = 48 * 1024;
const MAX_RESULT: usize = 16 * 1024;
const MAX_EVIDENCE: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    artifact_id: String,
    package: String,
    os: String,
    cpu: String,
    version: String,
    source_url: String,
    registry_integrity: String,
    scope: String,
    archive_sha256: String,
    report_sha256: String,
    scanned_at: String,
    #[serde(default)]
    compared_to_version: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct EvidenceRow {
    evidence_id: String,
    rule_id: String,
    marker_id: String,
    category: String,
    kind: String,
    file_sha256: String,
    file_size: u64,
    format: String,
    entropy_millibits: u32,
    offset: usize,
    length: usize,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct PacketBody {
    schema_version: u32,
    policy: String,
    artifact_id: String,
    package: String,
    os: String,
    cpu: String,
    version: String,
    source_url: String,
    archive_sha256: String,
    report_sha256: String,
    registry_integrity: String,
    provenance_status: String,
    scope: String,
    scanner_version: String,
    ruleset_version: String,
    limits_sha256: String,
    scanned_files: usize,
    scanned_bytes: u64,
    evidence_total: usize,
    evidence_omitted: usize,
    runtime_behavior: String,
    evidence: Vec<EvidenceRow>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    packet_sha256: String,
    body: PacketBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelResult {
    schema_version: u32,
    packet_sha256: String,
    report_sha256: String,
    runtime_behavior: String,
    items: Vec<ReviewItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewItem {
    evidence_ids: Vec<String>,
    classification: String,
    confidence: String,
    rationale: String,
}

#[derive(Serialize)]
struct Validation {
    schema_version: u32,
    packet_sha256: String,
    result_sha256: String,
    report_sha256: String,
    evidence_referenced: usize,
    evidence_unreviewed: usize,
    classification_counts: BTreeMap<String, usize>,
    schema_and_references_valid: bool,
    human_review_required: bool,
    runtime_behavior: &'static str,
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| "JSON serialization failed")?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(unix)]
fn open_regular(path: &Path) -> Result<File, String> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::path::Component;
    let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open(
        if path.is_absolute() { "/" } else { "." },
        directory_flags,
        Mode::empty(),
    )
    .map_err(|_| "cannot open input root")?;
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => parts.push(name),
            _ => return Err("parent traversal and prefixes are forbidden".into()),
        }
    }
    let (last, parents) = parts.split_last().ok_or("input must name a regular file")?;
    for name in parents {
        dir = openat(&dir, *name, directory_flags, Mode::empty())
            .map_err(|_| "invalid input directory")?;
    }
    let fd = openat(
        &dir,
        *last,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "cannot open input file without following links")?;
    let file = File::from(fd);
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("input must be a regular file".into());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular(_path: &Path) -> Result<File, String> {
    Err("offline review file opening is not yet supported on this platform".into())
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input read failed")?;
    if bytes.len() > max {
        return Err("input size limit".into());
    }
    Ok(bytes)
}

fn is_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && s != "."
        && s != ".."
}
fn package(s: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
    };
    if s.len() > 128 {
        return false;
    }
    if let Some(scoped) = s.strip_prefix('@') {
        scoped
            .split_once('/')
            .is_some_and(|(owner, name)| part(owner) && part(name))
    } else {
        part(s)
    }
}
fn official_url(package_name: &str, version: &str) -> String {
    let base = package_name.rsplit('/').next().unwrap_or("");
    format!("https://registry.npmjs.org/{package_name}/-/{base}-{version}.tgz")
}

fn version(s: &str) -> bool {
    if !token(s) || s.contains('_') {
        return false;
    }
    let (core, suffix) = s.split_once('-').map_or((s, None), |(a, b)| (a, Some(b)));
    let pieces: Vec<_> = core.split('.').collect();
    pieces.len() == 3
        && pieces
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && suffix.is_none_or(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        })
}

fn strict_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 || [b[4], b[7], b[10], b[13], b[16], b[19]] != *b"--T::Z" {
        return false;
    }
    let part = |a: usize, z: usize| {
        if b[a..z].iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(&b[a..z]).ok()?.parse::<u32>().ok()
        } else {
            None
        }
    };
    let Some((year, month, day, hour, minute, second)) = part(0, 4)
        .zip(part(5, 7))
        .zip(part(8, 10))
        .zip(part(11, 13))
        .zip(part(14, 16))
        .zip(part(17, 19))
        .map(|(((((a, b), c), d), e), f)| (a, b, c, d, e, f))
    else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    year > 0 && day > 0 && day <= max && hour < 24 && minute < 60 && second < 60
}

fn integrity_digest(value: &str) -> Result<Vec<u8>, String> {
    let raw = value.strip_prefix("sha512-").ok_or("SHA512 SRI required")?;
    let bytes = STANDARD.decode(raw).map_err(|_| "invalid SHA512 SRI")?;
    if bytes.len() != 64 || STANDARD.encode(&bytes) != raw {
        return Err("noncanonical SHA512 SRI".into());
    }
    Ok(bytes)
}

fn validate_receipt(
    receipt: &Receipt,
    report: &Report,
    report_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if !token(&receipt.artifact_id)
        || !package(&receipt.package)
        || !token(&receipt.os)
        || !token(&receipt.cpu)
        || !version(&receipt.version)
        || !strict_utc(&receipt.scanned_at)
        || receipt
            .compared_to_version
            .as_ref()
            .is_some_and(|v| !version(v))
        || receipt.scope != "verified-tgz-all-regular-members"
        || !is_hash(&receipt.archive_sha256)
        || !is_hash(&receipt.report_sha256)
        || digest(report_bytes) != receipt.report_sha256
    {
        return Err("receipt identity or report digest mismatch".into());
    }
    let url = official_url(&receipt.package, &receipt.version);
    if receipt.source_url != url
        || report.provenance.artifact_id != receipt.artifact_id
        || report.provenance.version != receipt.version
        || report.provenance.source_url.as_deref() != Some(&url)
        || report.provenance.archive_sha256.as_deref() != Some(&receipt.archive_sha256)
    {
        return Err("receipt/report source or archive identity mismatch".into());
    }
    let limits = &report.limits;
    let cap = Limits::default();
    if report.schema_version != SCHEMA
        || report.scanner_version != env!("CARGO_PKG_VERSION")
        || report.ruleset_version != RULESET
        || !report.coverage.complete
        || !report.coverage.skipped.is_empty()
        || report.files.is_empty()
        || report.coverage.scanned_files != report.files.len()
        || report.coverage.scanned_bytes
            != report
                .files
                .iter()
                .try_fold(0u64, |a, f| a.checked_add(f.size))
                .ok_or("report bytes overflow")?
        || limits.max_file_bytes == 0
        || limits.max_file_bytes > cap.max_file_bytes
        || limits.max_total_bytes == 0
        || limits.max_total_bytes > cap.max_total_bytes
        || limits.max_entries == 0
        || limits.max_entries > cap.max_entries
        || limits.max_depth > cap.max_depth
        || limits.max_evidence_per_rule != cap.max_evidence_per_rule
        || !report.assessment.static_only
        || report.assessment.runtime_behavior != "untested"
        || report.assessment.conclusion != "not_a_spyware_verdict"
        || report.files.iter().any(|f| !valid_relpath(&f.path))
        || report.files.windows(2).any(|w| w[0].path >= w[1].path)
    {
        return Err("unsupported or incomplete canonical report".into());
    }
    integrity_digest(&receipt.registry_integrity)
}

struct Hashing<R> {
    inner: R,
    sha256: Sha256,
    sha512: Sha512,
    count: u64,
}
impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count = self
            .count
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("archive size overflow"))?;
        if self.count > MAX_ARCHIVE {
            return Err(io::Error::other("archive size limit"));
        }
        self.sha256.update(&buf[..n]);
        self.sha512.update(&buf[..n]);
        Ok(n)
    }
}
fn octal(field: &[u8]) -> Result<u64, String> {
    let raw = field
        .iter()
        .skip_while(|&&b| b == b' ')
        .take_while(|&&b| b != 0 && b != b' ')
        .copied()
        .collect::<Vec<_>>();
    if raw.is_empty() || raw.iter().any(|b| !(b'0'..=b'7').contains(b)) {
        return Err("invalid tar number".into());
    }
    let end = field.iter().position(|&b| b != b' ').unwrap_or(field.len()) + raw.len();
    if field[end..].iter().any(|&b| b != 0 && b != b' ') {
        return Err("invalid tar numeric padding".into());
    }
    u64::from_str_radix(
        std::str::from_utf8(&raw).map_err(|_| "invalid tar number")?,
        8,
    )
    .map_err(|_| "tar number overflow".into())
}
fn tar_text(field: &[u8]) -> Result<&str, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if field[end..].iter().any(|&b| b != 0) {
        return Err("invalid tar name padding".into());
    }
    std::str::from_utf8(&field[..end]).map_err(|_| "non-UTF8 tar name".into())
}
fn checked_read<R: Read>(
    reader: &mut R,
    bytes: &mut [u8],
    expanded: &mut u64,
    max: u64,
) -> Result<(), String> {
    *expanded = expanded
        .checked_add(bytes.len() as u64)
        .ok_or("tar expanded overflow")?;
    if *expanded > max {
        return Err("tar expanded size limit".into());
    }
    reader
        .read_exact(bytes)
        .map_err(|_| "tar truncated or invalid gzip".into())
}

fn verify_archive(
    path: &Path,
    receipt: &Receipt,
    report: &Report,
    expected_sri: &[u8],
) -> Result<(), String> {
    let file = open_regular(path)?;
    if file
        .metadata()
        .map_err(|_| "archive metadata failed")?
        .len()
        > MAX_ARCHIVE
    {
        return Err("archive size limit".into());
    }
    let input = Hashing {
        inner: file,
        sha256: Sha256::new(),
        sha512: Sha512::new(),
        count: 0,
    };
    let mut reader = MultiGzDecoder::new(input);
    let max_expanded = Limits::default().max_total_bytes
        + Limits::default().max_entries as u64 * 2048
        + 1024 * 1024;
    let mut expanded = 0u64;
    let mut total = 0u64;
    let mut entry_count = 0usize;
    let mut names = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    let mut files = BTreeSet::new();
    let expected: BTreeMap<_, _> = report.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let matcher =
        AhoCorasick::new(INDICATORS.iter().map(|i| i.pattern)).map_err(|_| "invalid ruleset")?;
    let mut block = [0u8; 512];
    loop {
        checked_read(&mut reader, &mut block, &mut expanded, max_expanded)?;
        if block == [0; 512] {
            checked_read(&mut reader, &mut block, &mut expanded, max_expanded)?;
            if block != [0; 512] {
                return Err("missing second tar end marker".into());
            }
            let mut tail = [0u8; 65536];
            loop {
                let n = reader.read(&mut tail).map_err(|_| "invalid gzip trailer")?;
                if n == 0 {
                    break;
                }
                expanded = expanded
                    .checked_add(n as u64)
                    .ok_or("tar expanded overflow")?;
                if expanded > max_expanded || tail[..n].iter().any(|&b| b != 0) {
                    return Err("invalid tar trailing data".into());
                }
            }
            break;
        }
        entry_count += 1;
        if entry_count > report.limits.max_entries {
            return Err("tar entry limit".into());
        }
        let checksum = block
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32u64
                } else {
                    u64::from(*b)
                }
            })
            .sum::<u64>();
        if octal(&block[148..156])? != checksum {
            return Err("tar header checksum mismatch".into());
        }
        if &block[257..263] != b"ustar\0" && &block[257..263] != b"ustar " {
            return Err("unsupported tar header".into());
        }
        let kind = block[156];
        if !matches!(kind, 0 | b'0' | b'5') || block[157..257].iter().any(|&b| b != 0) {
            return Err("unsupported tar entry type".into());
        }
        let name = tar_text(&block[..100])?;
        let prefix = if &block[257..263] == b"ustar\0" {
            tar_text(&block[345..500])?
        } else {
            ""
        };
        let combined = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let relative = if kind == b'5' {
            combined.strip_suffix('/').unwrap_or(&combined)
        } else {
            &combined
        };
        if !relative.is_ascii()
            || !valid_relpath(relative)
            || relative.split('/').count() > report.limits.max_depth
            || !names.insert(relative.to_ascii_lowercase())
        {
            return Err("unsafe or duplicate tar member path".into());
        }
        let parts: Vec<_> = relative.split('/').collect();
        for n in 1..parts.len() {
            dirs.insert(parts[..n].join("/"));
        }
        let size = octal(&block[124..136])?;
        if kind == b'5' {
            if size != 0 {
                return Err("tar directory payload forbidden".into());
            }
            dirs.insert(relative.to_owned());
            continue;
        }
        if size > report.limits.max_file_bytes {
            return Err("tar member size limit".into());
        }
        total = total.checked_add(size).ok_or("tar byte overflow")?;
        if total > report.limits.max_total_bytes {
            return Err("tar total size limit".into());
        }
        let entry = expected.get(relative).ok_or("unexpected archive member")?;
        if entry.size != size {
            return Err("archive member length differs from report".into());
        }
        let mut bytes = vec![0u8; usize::try_from(size).map_err(|_| "tar member size overflow")?];
        checked_read(&mut reader, &mut bytes, &mut expanded, max_expanded)?;
        if analyze_entry(
            relative,
            &bytes,
            &matcher,
            report.limits.max_evidence_per_rule,
        ) != **entry
        {
            return Err("archive member findings or hash differ from report".into());
        }
        files.insert(relative.to_owned());
        let padding = ((512 - size % 512) % 512) as usize;
        checked_read(
            &mut reader,
            &mut block[..padding],
            &mut expanded,
            max_expanded,
        )?;
        if block[..padding].iter().any(|&b| b != 0) {
            return Err("nonzero tar padding".into());
        }
    }
    if files.len() != expected.len()
        || total != report.coverage.scanned_bytes
        || files.iter().any(|p| dirs.contains(p))
        || files.len() + dirs.len() + 1 > report.limits.max_entries
    {
        return Err("archive inventory differs from report".into());
    }
    let hashes = reader.into_inner();
    if format!("{:x}", hashes.sha256.finalize()) != receipt.archive_sha256
        || hashes.sha512.finalize().as_slice() != expected_sri
    {
        return Err("archive supplied SHA256/SHA512 mismatch".into());
    }
    Ok(())
}

fn evidence_id(row: &EvidenceRow) -> String {
    digest(
        format!(
            "spycanary-review-evidence-v1\0{}\0{}\0{}\0{}\0{}",
            row.file_sha256, row.rule_id, row.marker_id, row.offset, row.length
        )
        .as_bytes(),
    )
}
fn rank(s: &str) -> u8 {
    if s.starts_with("case.") {
        0
    } else if s.starts_with("capability.") {
        1
    } else if s.starts_with("marker.") {
        2
    } else {
        3
    }
}
fn sort_key(e: &EvidenceRow) -> (u8, &str, &str, usize, usize, &str) {
    (
        rank(&e.rule_id),
        &e.file_sha256,
        &e.rule_id,
        e.offset,
        e.length,
        &e.marker_id,
    )
}
fn known_evidence(e: &EvidenceRow) -> bool {
    if INDICATORS.iter().any(|i| {
        i.rule == e.rule_id
            && i.marker == e.marker_id
            && i.category == e.category
            && e.kind == "static_indicator"
            && i.pattern.len() == e.length
    }) {
        return true;
    }
    match e.rule_id.as_str() {
        "case.umber-finch.payload-sha256" => {
            e.marker_id == "objective_see_payload_sha256"
                && e.category == "case_indicator"
                && e.kind == "static_indicator"
                && e.offset == 0
                && e.length as u64 == e.file_size
        }
        "heuristic.opaque.high-entropy" => {
            e.marker_id == "whole_file_entropy"
                && e.category == "opaque"
                && e.kind == "heuristic"
                && e.offset == 0
                && e.length as u64 == e.file_size
        }
        "heuristic.opaque.encoded-run" => {
            e.marker_id == "encoded_like_run"
                && e.category == "opaque"
                && e.kind == "heuristic"
                && e.length >= 4096
        }
        "heuristic.analysis-fingerprint-telemetry-cluster" => {
            e.category == "cooccurrence"
                && e.kind == "heuristic"
                && INDICATORS.iter().any(|i| {
                    matches!(i.category, "anti_analysis" | "fingerprint" | "telemetry")
                        && i.marker == e.marker_id
                        && i.pattern.len() == e.length
                })
        }
        _ => false,
    }
}

fn packet_digest(body: &PacketBody) -> Result<String, String> {
    let mut bytes = b"spycanary-review-packet-v1\0".to_vec();
    bytes.extend(canonical(body)?);
    Ok(digest(&bytes))
}
fn validate_packet(packet: &Packet) -> Result<(), String> {
    let b = &packet.body;
    if b.schema_version != 1
        || b.policy != POLICY
        || !token(&b.artifact_id)
        || !package(&b.package)
        || !token(&b.os)
        || !token(&b.cpu)
        || !version(&b.version)
        || b.source_url != official_url(&b.package, &b.version)
        || !is_hash(&b.archive_sha256)
        || !is_hash(&b.report_sha256)
        || !is_hash(&b.limits_sha256)
        || b.provenance_status != "matched_supplied_receipt_and_archive_not_publisher_signature"
        || b.scope != "verified-tgz-all-regular-members"
        || b.scanner_version != env!("CARGO_PKG_VERSION")
        || b.ruleset_version != RULESET
        || b.runtime_behavior != "untested"
        || b.scanned_files == 0
        || b.scanned_files > Limits::default().max_entries
        || b.scanned_bytes > Limits::default().max_total_bytes
        || b.evidence_total > b.scanned_files.saturating_mul(128)
        || b.evidence.len() > MAX_EVIDENCE
        || b.evidence.len().checked_add(b.evidence_omitted) != Some(b.evidence_total)
        || packet.packet_sha256 != packet_digest(b)?
    {
        return Err("invalid packet identity or limits".into());
    }
    integrity_digest(&b.registry_integrity)?;
    let mut ids = BTreeSet::new();
    for e in &b.evidence {
        if !is_hash(&e.file_sha256)
            || e.file_size > Limits::default().max_file_bytes
            || e.entropy_millibits > 8000
            || !matches!(
                e.format.as_str(),
                "elf" | "macho_candidate" | "pe_candidate" | "wasm" | "utf8" | "binary"
            )
            || e.length == 0
            || e.offset
                .checked_add(e.length)
                .is_none_or(|end| end as u64 > e.file_size)
            || !known_evidence(e)
            || e.evidence_id != evidence_id(e)
            || !ids.insert(&e.evidence_id)
        {
            return Err("invalid packet evidence".into());
        }
    }
    if b.evidence
        .windows(2)
        .any(|w| sort_key(&w[0]) >= sort_key(&w[1]))
    {
        return Err("noncanonical packet evidence order".into());
    }
    Ok(())
}

fn export(archive: &Path, report_path: &Path, receipt_path: &Path) -> Result<Packet, String> {
    let report_bytes = read_bounded(report_path, MAX_REPORT as usize)?;
    let report: Report =
        serde_json::from_slice(&report_bytes).map_err(|_| "invalid report JSON")?;
    if canonical(&report)? != report_bytes {
        return Err("report must be canonical scanner JSON".into());
    }
    let receipt: Receipt = serde_json::from_slice(&read_bounded(receipt_path, 64 * 1024)?)
        .map_err(|_| "invalid receipt JSON")?;
    let expected = validate_receipt(&receipt, &report, &report_bytes)?;
    verify_archive(archive, &receipt, &report, &expected)?;
    let mut rows = Vec::new();
    let mut seen_files = BTreeSet::new();
    let mut total = 0usize;
    for file in &report.files {
        if !seen_files.insert(&file.sha256) {
            continue;
        }
        for finding in &file.findings {
            for marker in &finding.evidence {
                let mut row = EvidenceRow {
                    evidence_id: String::new(),
                    rule_id: finding.rule_id.clone(),
                    marker_id: marker.marker_id.clone(),
                    category: finding.category.clone(),
                    kind: finding.kind.clone(),
                    file_sha256: file.sha256.clone(),
                    file_size: file.size,
                    format: file.format.clone(),
                    entropy_millibits: file.entropy_millibits,
                    offset: marker.offset,
                    length: marker.length,
                };
                row.evidence_id = evidence_id(&row);
                total = total.checked_add(1).ok_or("evidence count overflow")?;
                match rows.binary_search_by(|e| sort_key(e).cmp(&sort_key(&row))) {
                    Ok(_) => return Err("duplicate canonical evidence".into()),
                    Err(index) if index < MAX_EVIDENCE => {
                        rows.insert(index, row);
                        if rows.len() > MAX_EVIDENCE {
                            rows.pop();
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
    let mut body = PacketBody {
        schema_version: 1,
        policy: POLICY.into(),
        artifact_id: receipt.artifact_id,
        package: receipt.package,
        os: receipt.os,
        cpu: receipt.cpu,
        version: receipt.version,
        source_url: receipt.source_url,
        archive_sha256: receipt.archive_sha256,
        report_sha256: receipt.report_sha256,
        registry_integrity: receipt.registry_integrity,
        provenance_status: "matched_supplied_receipt_and_archive_not_publisher_signature".into(),
        scope: receipt.scope,
        scanner_version: report.scanner_version,
        ruleset_version: report.ruleset_version,
        limits_sha256: digest(
            &serde_json::to_vec(
                &serde_json::to_value(&report.limits).map_err(|_| "limits serialization failed")?,
            )
            .map_err(|_| "limits serialization failed")?,
        ),
        scanned_files: report.coverage.scanned_files,
        scanned_bytes: report.coverage.scanned_bytes,
        evidence_total: total,
        evidence_omitted: total - rows.len(),
        runtime_behavior: "untested".into(),
        evidence: rows,
    };
    loop {
        let packet = Packet {
            packet_sha256: packet_digest(&body)?,
            body,
        };
        validate_packet(&packet)?;
        if canonical(&packet)?.len() <= MAX_PACKET {
            return Ok(packet);
        }
        body = packet.body;
        body.evidence.pop().ok_or("packet size limit")?;
        body.evidence_omitted += 1;
    }
}

fn validate(packet_path: &Path, result_path: &Path) -> Result<Validation, String> {
    let packet_bytes = read_bounded(packet_path, MAX_PACKET)?;
    let packet: Packet =
        serde_json::from_slice(&packet_bytes).map_err(|_| "invalid packet JSON")?;
    if canonical(&packet)? != packet_bytes {
        return Err("packet must be canonical export JSON".into());
    }
    validate_packet(&packet)?;
    let result_bytes = read_bounded(result_path, MAX_RESULT)?;
    let result: ModelResult =
        serde_json::from_slice(&result_bytes).map_err(|_| "invalid review result JSON")?;
    if result.schema_version != 1
        || result.packet_sha256 != packet.packet_sha256
        || result.report_sha256 != packet.body.report_sha256
        || result.runtime_behavior != "untested"
        || result.items.len() > MAX_EVIDENCE
    {
        return Err("review result identity or scope mismatch".into());
    }
    let known: BTreeSet<_> = packet
        .body
        .evidence
        .iter()
        .map(|e| e.evidence_id.as_str())
        .collect();
    let mut used = BTreeSet::new();
    let mut counts = BTreeMap::new();
    for item in &result.items {
        if !matches!(
            item.classification.as_str(),
            "benign_compatible" | "needs_human_review" | "unresolved" | "privacy_relevant_static"
        ) || !matches!(item.confidence.as_str(), "low" | "medium" | "high")
            || item.evidence_ids.is_empty()
            || item.evidence_ids.len() > 8
            || item.rationale.is_empty()
            || item.rationale.len() > 512
            || item.rationale.chars().any(|c| {
                c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
        {
            return Err("invalid review classification or rationale".into());
        }
        for id in &item.evidence_ids {
            if !known.contains(id.as_str()) || !used.insert(id) {
                return Err("unknown or duplicate review evidence reference".into());
            }
        }
        *counts.entry(item.classification.clone()).or_insert(0) += 1;
    }
    Ok(Validation {
        schema_version: 1,
        packet_sha256: packet.packet_sha256,
        result_sha256: digest(&result_bytes),
        report_sha256: packet.body.report_sha256,
        evidence_referenced: used.len(),
        evidence_unreviewed: known.len() - used.len(),
        classification_counts: counts,
        schema_and_references_valid: true,
        human_review_required: true,
        runtime_behavior: "untested",
    })
}

pub(super) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let operation = args
        .next()
        .ok_or("review export ARCHIVE REPORT RECEIPT | review validate PACKET RESULT")?;
    let first = PathBuf::from(args.next().ok_or("missing review input")?);
    let second = PathBuf::from(args.next().ok_or("missing review input")?);
    match operation.as_str() {
        "export" => {
            let third = PathBuf::from(args.next().ok_or("missing verified receipt")?);
            if args.next().is_some() {
                return Err("unexpected review export argument".into());
            }
            super::print_json(&export(&first, &second, &third)?)
        }
        "validate" => {
            if args.next().is_some() {
                return Err("unexpected review validate argument".into());
            }
            super::print_json(&validate(&first, &second)?)
        }
        _ => Err("unknown review operation".into()),
    }
}
