use aho_corasick::AhoCorasick;
use serde::Serialize;
use std::{fs, io::Read, path::PathBuf};

const MAX_FILE: u64 = 512 * 1024 * 1024;
const MAX_PROBES: usize = 4096;
const MAX_EVIDENCE: usize = 64;
const WINDOW: usize = 4096;
const ENTROPY_THRESHOLD: u32 = 7500;
const MAGICS: &[&[u8]] = &[
    b"\x7fELF",
    b"MZ",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\0asm",
];

#[derive(Serialize)]
struct Span {
    offset: usize,
    length: usize,
    sha256: String,
}

impl Span {
    fn new(offset: usize, bytes: &[u8]) -> Self {
        Self {
            offset,
            length: bytes.len(),
            sha256: super::digest(bytes),
        }
    }
}

#[derive(Serialize)]
struct HeaderCandidate {
    kind: &'static str,
    embedded: bool,
    span: Span,
}

#[derive(Serialize)]
struct OpaqueWindow {
    span: Span,
    entropy_millibits: u32,
}

#[derive(Serialize)]
struct ComponentReport {
    schema_version: u32,
    scanner_version: &'static str,
    profile: &'static str,
    input_sha256: String,
    input_bytes: usize,
    header_probes: usize,
    header_probe_limit_hit: bool,
    header_evidence_limit_hit: bool,
    opaque_windows_examined: usize,
    opaque_evidence_limit_hit: bool,
    trailing_unmeasured_bytes: usize,
    header_candidates: Vec<HeaderCandidate>,
    opaque_windows: Vec<OpaqueWindow>,
    runtime_behavior: &'static str,
    conclusion: &'static str,
}

fn u16_at(bytes: &[u8], at: usize, le: bool) -> Option<u16> {
    let v = bytes.get(at..at + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(v)
    } else {
        u16::from_be_bytes(v)
    })
}

fn u32_at(bytes: &[u8], at: usize, le: bool) -> Option<u32> {
    let v = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(v)
    } else {
        u32::from_be_bytes(v)
    })
}

fn u64_at(bytes: &[u8], at: usize, le: bool) -> Option<u64> {
    let v = bytes.get(at..at + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(v)
    } else {
        u64::from_be_bytes(v)
    })
}

fn table_fits(
    input_len: usize,
    header: usize,
    at: u64,
    width: u16,
    count: u16,
    expected_width: u16,
) -> bool {
    if count == 0 {
        return at == 0;
    }
    at >= header as u64
        && width == expected_width
        && at
            .checked_add(u64::from(width) * u64::from(count))
            .is_some_and(|end| end <= input_len as u64)
}

fn elf(bytes: &[u8]) -> Option<(&'static str, usize)> {
    let class = *bytes.get(4)?;
    let le = match bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    if bytes.get(6) != Some(&1)
        || !matches!(u16_at(bytes, 16, le)?, 1..=4)
        || u16_at(bytes, 18, le)? == 0
        || u32_at(bytes, 20, le)? != 1
    {
        return None;
    }
    let (kind, header, phoff, shoff, sizes, phwidth, shwidth) = match class {
        1 => (
            "elf32",
            52,
            u64::from(u32_at(bytes, 28, le)?),
            u64::from(u32_at(bytes, 32, le)?),
            40,
            32,
            40,
        ),
        2 => (
            "elf64",
            64,
            u64_at(bytes, 32, le)?,
            u64_at(bytes, 40, le)?,
            52,
            56,
            64,
        ),
        _ => return None,
    };
    let phnum = u16_at(bytes, sizes + 4, le)?;
    let shnum = u16_at(bytes, sizes + 8, le)?;
    if u16_at(bytes, sizes, le)? as usize != header
        || (phnum == 0 && shnum == 0)
        || phnum == u16::MAX
        || !table_fits(
            bytes.len(),
            header,
            phoff,
            u16_at(bytes, sizes + 2, le)?,
            phnum,
            phwidth,
        )
        || !table_fits(
            bytes.len(),
            header,
            shoff,
            u16_at(bytes, sizes + 6, le)?,
            shnum,
            shwidth,
        )
    {
        return None;
    }
    bytes.get(..header)?;
    Some((kind, header))
}

fn pe(bytes: &[u8]) -> Option<(&'static str, usize)> {
    let pe = usize::try_from(u32_at(bytes, 60, true)?).ok()?;
    if !(64..=65536).contains(&pe) || bytes.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let sections = u16_at(bytes, pe + 6, true)? as usize;
    let optional = u16_at(bytes, pe + 20, true)? as usize;
    if u16_at(bytes, pe + 4, true)? == 0 || !(1..=96).contains(&sections) {
        return None;
    }
    let (kind, minimum) = match u16_at(bytes, pe + 24, true)? {
        0x10b => ("pe32", 96),
        0x20b => ("pe32_plus", 112),
        _ => return None,
    };
    if optional < minimum {
        return None;
    }
    let end = pe + 24 + optional + sections * 40;
    bytes.get(..end)?;
    Some((kind, end))
}

fn macho(bytes: &[u8], wide: bool, le: bool) -> Option<(&'static str, usize)> {
    let header = if wide { 32 } else { 28 };
    let cmds = u32_at(bytes, 16, le)?;
    let size = u32_at(bytes, 20, le)?;
    if u32_at(bytes, 4, le)? == 0
        || !matches!(u32_at(bytes, 12, le)?, 1..=12)
        || !(1..=4096).contains(&cmds)
        || size < cmds * 8
        || u64::from(size) + header as u64 > bytes.len() as u64
    {
        return None;
    }
    Some((if wide { "macho64" } else { "macho32" }, header))
}

fn header_candidate(pattern: usize, bytes: &[u8]) -> Option<(&'static str, usize)> {
    match pattern {
        0 => elf(bytes),
        1 => pe(bytes),
        2 => macho(bytes, true, true),
        3 => macho(bytes, true, false),
        4 => macho(bytes, false, true),
        5 => macho(bytes, false, false),
        6 if bytes.starts_with(b"\0asm\x01\0\0\0") => Some(("wasm_v1", 8)),
        _ => None,
    }
}

fn inspect(bytes: &[u8]) -> Result<ComponentReport, String> {
    let matcher = AhoCorasick::new(MAGICS).map_err(|_| "invalid component profile")?;
    let mut probes = 0;
    let mut probe_limit = false;
    let mut header_limit = false;
    let mut headers = Vec::new();
    for found in matcher.find_overlapping_iter(bytes) {
        if probes == MAX_PROBES {
            probe_limit = true;
            break;
        }
        probes += 1;
        let offset = found.start();
        if let Some((kind, length)) = header_candidate(found.pattern().as_usize(), &bytes[offset..])
        {
            if headers.len() == MAX_EVIDENCE {
                header_limit = true;
            } else {
                headers.push(HeaderCandidate {
                    kind,
                    embedded: offset != 0,
                    span: Span::new(offset, &bytes[offset..offset + length]),
                });
            }
        }
    }

    let mut opaque = Vec::new();
    let mut opaque_limit = false;
    for (index, window) in bytes.chunks_exact(WINDOW).enumerate() {
        let h = super::entropy(window);
        if h < ENTROPY_THRESHOLD {
            continue;
        }
        if opaque.len() == MAX_EVIDENCE {
            opaque_limit = true;
        } else {
            opaque.push(OpaqueWindow {
                span: Span::new(index * WINDOW, window),
                entropy_millibits: h,
            });
        }
    }
    Ok(ComponentReport {
        schema_version: 1,
        scanner_version: env!("CARGO_PKG_VERSION"),
        profile: "component-header-windows-v1",
        input_sha256: super::digest(bytes),
        input_bytes: bytes.len(),
        header_probes: probes,
        header_probe_limit_hit: probe_limit,
        header_evidence_limit_hit: header_limit,
        opaque_windows_examined: bytes.len() / WINDOW,
        opaque_evidence_limit_hit: opaque_limit,
        trailing_unmeasured_bytes: bytes.len() % WINDOW,
        header_candidates: headers,
        opaque_windows: opaque,
        runtime_behavior: "untested",
        conclusion: "static_review_leads_only",
    })
}

pub(super) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let path = PathBuf::from(args.next().ok_or("missing component file")?);
    let mut max = MAX_FILE;
    if let Some(flag) = args.next() {
        if flag != "--max-file-bytes" {
            return Err("unknown component option".into());
        }
        max = args
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&value| value > 0 && value <= MAX_FILE)
            .ok_or("invalid component file limit")?;
        if args.next().is_some() {
            return Err("unexpected component argument".into());
        }
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| "component input unavailable")?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("component input must be a regular file".into());
    }
    if meta.len() > max {
        return Err("component file size limit".into());
    }
    let file = fs::File::open(&path).map_err(|_| "component input unavailable")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() == meta.len())
    {
        return Err("changed component input".into());
    }
    let mut bytes = Vec::new();
    file.take(meta.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "component read failed")?;
    if bytes.len() as u64 != meta.len() {
        return Err("changed component input".into());
    }
    super::print_json(&inspect(&bytes)?)
}
