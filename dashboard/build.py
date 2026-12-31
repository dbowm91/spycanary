#!/usr/bin/env python3
"""Project allowlisted, sanitized v1 reports into a static directory."""
import argparse
import datetime as dt
import hashlib
import html
import json
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
KINDS = {"static_indicator", "heuristic"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
MAX_REPORT = 64 * 1024 * 1024

def require(ok, message):
    if not ok:
        raise ValueError(message)

def token(value):
    require(isinstance(value, str) and ID.fullmatch(value), "invalid metadata identifier")
    return value

def sha(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "invalid SHA-256")
    return value

def date(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value), "UTC timestamp required")
    dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return value

def public_url(value):
    if value is None:
        return None
    require(isinstance(value, str) and len(value) <= 512 and not any(c.isspace() or ord(c) < 32 for c in value), "bad public URL")
    u = urlsplit(value)
    require(u.scheme == "https" and u.hostname and not u.username and not u.password and not u.query and not u.fragment and u.port in (None, 443), "public HTTPS URL without credentials, query or fragment required")
    return value

def integer(n):
    require(type(n) is int and n >= 0, "nonnegative integer required")
    return n

def parse_report(entry, root, rules):
    filename = token(entry["report"])
    require(filename.endswith(".json"), "JSON filename required")
    path = root / filename
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_REPORT, "missing, symlinked or oversized report")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == sha(entry["report_sha256"]), "report hash mismatch")
    r = json.loads(raw)
    require(r["schema_version"] == 1, "unsupported scanner schema")
    artifact = token(entry["artifact_id"])
    version = token(entry["version"])
    p = r["provenance"]
    require(p["artifact_id"] == artifact and p["version"] == version, "provenance mismatch")
    source = public_url(entry.get("source_url"))
    require(p.get("source_url") == source, "source mismatch")
    archive = entry.get("archive_sha256")
    if archive is not None:
        sha(archive)
    require(p.get("archive_sha256") == archive, "archive hash mismatch")
    a = r["assessment"]
    require(a["static_only"] is True and a["runtime_behavior"] == "untested" and a["conclusion"] == "not_a_spyware_verdict", "unsupported assessment")
    c = r["coverage"]
    require(type(c["complete"]) is bool and isinstance(c["skipped"], list), "invalid coverage")
    scanned_files = integer(c["scanned_files"])
    scanned_bytes = integer(c["scanned_bytes"])
    findings = {}
    require(isinstance(r["files"], list), "invalid file list")
    require(len(r["files"]) == scanned_files and sum(integer(f["size"]) for f in r["files"]) == scanned_bytes, "file coverage totals disagree")
    require(isinstance(r["limits"], dict), "invalid limit profile")
    limit_profile = hashlib.sha256(json.dumps(r["limits"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    for f in r["files"]:
        for finding in f["findings"]:
            rule = token(finding["rule_id"])
            kind = finding["kind"]
            require(kind in KINDS, "unknown evidence class")
            if rule not in rules:
                raise ValueError("finding rule not in public rule allowlist")
            key = (rule, kind)
            findings[key] = findings.get(key, 0) + 1
    release = entry.get("released_at")
    release_source = public_url(entry.get("release_source_url"))
    require((release is None) == (release_source is None), "release timestamp requires source URL")
    if release is not None:
        release = date(release)
    return {"artifact": artifact, "version": version, "date": date(entry["scanned_at"]), "release": release, "release_source": release_source, "source": source,
            "archive": archive, "digest": digest, "scanner": token(r["scanner_version"]), "ruleset": token(r["ruleset_version"]),
            "complete": c["complete"], "scanned_files": scanned_files, "scanned_bytes": scanned_bytes,
            "skipped": len(c["skipped"]), "findings": findings, "scope": token(entry["scope"]), "limit_profile": limit_profile}

def e(x):
    return html.escape(str(x), quote=True)

def render(entries, rules, demo):
    grouped = {}
    for r in entries:
        grouped.setdefault(r["artifact"], []).append(r)
    blocks = []
    for product, rows in sorted(grouped.items()):
        released = all(r["release"] is not None for r in rows)
        rows.sort(key=lambda r:((r["release"] if released else r["date"]), r["date"], r["version"], r["digest"]))
        latest_label = "Latest recorded release" if released else "Latest scan"
        latest = rows[-1]
        history = []
        previous = None
        for r in rows:
            comparable = previous is not None and r["complete"] and previous["complete"] and all(r[k] == previous[k] for k in ("scanner","ruleset","scope","limit_profile"))
            now = set(r["findings"])
            old = set(previous["findings"]) if comparable else set()
            if comparable:
                delta = "Newly observed: " + (", ".join(e(x[0] + " (" + x[1] + ")") for x in sorted(now-old)) or "none") + "; no longer observed: " + (", ".join(e(x[0] + " (" + x[1] + ")") for x in sorted(old-now)) or "none")
            else:
                delta = "No comparable prior scan (requires identical scanner, ruleset, limits and declared scope, with complete static coverage)."
            previous = r
            status = "Static coverage complete" if r["complete"] else "Static coverage incomplete"
            status += " · " + ("no rule findings observed" if not now else f"{sum(r['findings'].values())} rule findings observed")
            if r["scanned_files"] == 0:
                status = "No files scanned — untested"
            source = e(r["source"]) if r["source"] else "Not supplied"
            finding_rows = []
            for (rule, kind), count in sorted(r["findings"].items()):
                sev = rules[rule]
                finding_rows.append(f'<tr class="finding" data-rule="{e(rule)}" data-severity="{e(sev)}"><td>{e(rule)}</td><td>{e(sev)}</td><td>{e(kind.replace("_", " "))}</td><td>{count}</td></tr>')
            table = '<p>No static rule findings listed.</p>' if not finding_rows else '<table><thead><tr><th>Rule</th><th>Severity*</th><th>Evidence</th><th>Count</th></tr></thead><tbody>' + "".join(finding_rows) + '</tbody></table>'
            release_detail = f'<dt>Released (operator verified)</dt><dd>{e(r["release"])} — {e(r["release_source"])}</dd>' if r["release"] else ""
            history.append(f'<article><h3>{e(r["version"])} <span class="muted">{e(r["date"])}</span></h3><p><strong>{e(status)}</strong></p><p>{delta}</p>{table}<details><summary>Coverage &amp; provenance</summary><dl>{release_detail}<dt>Declared scope</dt><dd>{e(r["scope"])}</dd><dt>Files / bytes / skips</dt><dd>{r["scanned_files"]} / {r["scanned_bytes"]} / {r["skipped"]}</dd><dt>Limit profile SHA-256</dt><dd><code>{e(r["limit_profile"])}</code></dd><dt>Scanner / ruleset</dt><dd>{e(r["scanner"])} / {e(r["ruleset"])}</dd><dt>Source</dt><dd>{source}</dd><dt>Report SHA-256</dt><dd><code>{e(r["digest"])}</code></dd><dt>Archive SHA-256 (operator supplied)</dt><dd><code>{e(r["archive"] or "Not supplied")}</code></dd><dt>Runtime</dt><dd>Untested</dd></dl></details></article>')
        blocks.append(f'<section class="product"><h2>{e(product)}</h2><p>{e(latest_label)}: <strong>{e(latest["version"])}</strong> · {e(latest["date"])} · {"complete static coverage" if latest["complete"] and latest["scanned_files"] else "incomplete or untested static coverage"} · {sum(latest["findings"].values())} findings</p>' + "".join(reversed(history)) + '</section>')
    badge = "SYNTHETIC DEMONSTRATION — NOT REAL VENDOR FINDINGS" if demo else "Operator-supplied static scan reports"
    options = "".join(f'<option value="{e(rule)}">{e(rule)}</option>' for rule in sorted(rules))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'"><title>SpyCanary | Static audit dashboard</title><link rel="stylesheet" href="style.css"><script defer src="filter.js"></script></head>
<body><header><p class="eyebrow">SPYCANARY / STATIC AUDITS</p><h1>Observe, compare, investigate.</h1><p class="badge">{badge}</p><p>Static indicators and heuristics are not evidence of runtime transmission or spyware. Runtime behavior is untested. No observed findings is not a safety verdict.</p></header>
<main><section class="filters" aria-label="Finding filters"><label>Rule ID <select id="rule"><option value="">All rules</option>{options}</select></label><label>Severity* <select id="severity"><option value="">All levels</option>{"".join(f'<option>{s}</option>' for s in sorted(SEVERITIES | {"unrated"}))}</select></label><p id="results" aria-live="polite"></p></section><p class="muted">* Severity is the operator-maintained rule classification, not an automatic verdict. Changes compare rule/evidence-class presence, not exact file identity; paths and snippets are intentionally omitted. Scan dates come from the report manifest; groups with verified release dates are ordered by release, otherwise by observation. Archive hashes are operator supplied; scanner does not independently verify them.</p>{"".join(blocks) or "<p>No reports ingested. Products have not been tested in this dashboard.</p>"}</main>
<footer>Static report viewer · No analytics, external assets, or network requests from scripts.</footer></body></html>'''

def build(manifest, output):
    m = json.loads(manifest.read_text())
    require(m["schema_version"] == 1 and type(m["synthetic"]) is bool, "unsupported manifest")
    rules = m["rule_severity"]
    for rule, value in rules.items():
        token(rule)
        require(value in SEVERITIES | {"unrated"}, "invalid rule severity")
    rows = [parse_report(r, manifest.parent, rules) for r in m["reports"]]
    require(len({(r["artifact"],r["date"],r["version"]) for r in rows}) == len(rows), "duplicate timeline entry")
    require(not output.exists() or (output.is_dir() and not any(output.iterdir())), "output must be empty")
    output.mkdir(parents=True, exist_ok=True)
    (output / "index.html").write_text(render(rows,rules,m["synthetic"]), encoding="utf-8")
    for name in ("style.css","filter.js"):
        shutil.copyfile(BASE / "assets" / name, output / name)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("manifest",type=Path)
    p.add_argument("output",type=Path)
    a = p.parse_args()
    build(a.manifest,a.output)
