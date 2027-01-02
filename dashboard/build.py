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

def asset_url(name):
    digest = hashlib.sha256((BASE / "assets" / name).read_bytes()).hexdigest()
    return f"{name}?v={digest}"

def assessment_badge(review):
    if review is None:
        return '<span class="assessment unrated">Not assessed</span>'
    level = review["likelihood"]
    label = level.replace("_", " ").capitalize()
    return f'<span class="assessment {e(level)}">{e(label)} assessed likelihood</span>'


def assessment_details(review):
    if review is None:
        return ""
    signals = "".join(
        f'<li><strong>{e(signal["kind"].replace("_", " ").capitalize())}</strong> '
        f'{e(signal["summary"])} <code class="receipt">Receipt SHA-256: {e(signal["receipt_sha256"])}</code></li>'
        for signal in review["evidence"]
    )
    statement = ('<p class="assessment-statement">Appears to exhibit spyware-like behavior.</p>'
                 if review["likelihood"] in ("high", "very_high") else "")
    return (f'<section class="review"><p class="kicker">Reviewed assessment · {e(review["reviewed_at"][:10])}</p>'
            f'{statement}<p><strong>Trust boundary:</strong> {e(review["trust_boundary"]["summary"])}</p>'
            f'<h5>Evidence</h5><ul>{signals}</ul><h5>Model reasoning · {e(review["model"])}</h5>'
            f'<p>{e(review["rationale"])}</p></section>')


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
                finding_rows.append(f'<tr class="finding" data-rule="{e(rule)}" data-severity="{e(sev)}" data-kind="{e(kind)}"><td class="rule-id">{e(rule)}</td><td><span class="severity">{e(sev)}</span></td><td><span class="evidence {e(kind)}">{e(kind.replace("_", " "))}</span></td><td class="count">{count}</td></tr>')
            table = '<p class="empty">No static rule findings listed.</p>' if not finding_rows else '<div class="table-wrap"><table><thead><tr><th scope="col">Rule</th><th scope="col">Priority</th><th scope="col">Evidence</th><th scope="col">Count</th></tr></thead><tbody>' + "".join(finding_rows) + '</tbody></table></div>'
            release_detail = f'<dt>Released (operator verified)</dt><dd>{e(r["release"])} — {e(r["release_source"])}</dd>' if r["release"] else ""
            history.append(f'<article class="release"><div class="release-heading"><h4>{e(r["version"])}</h4><span class="timestamp">{e(r["date"])}</span></div>{assessment_badge(r.get("review"))}{assessment_details(r.get("review"))}<p class="coverage-label"><strong>{e(status)}</strong></p><p class="delta">{delta}</p>{table}<details><summary>Coverage &amp; provenance</summary><dl>{release_detail}<dt>Declared scope</dt><dd>{e(r["scope"])}</dd><dt>Files / bytes / skips</dt><dd>{r["scanned_files"]} / {r["scanned_bytes"]} / {r["skipped"]}</dd><dt>Limit profile SHA-256</dt><dd><code>{e(r["limit_profile"])}</code></dd><dt>Scanner / ruleset</dt><dd>{e(r["scanner"])} / {e(r["ruleset"])}</dd><dt>Source</dt><dd>{source}</dd><dt>Report SHA-256</dt><dd><code>{e(r["digest"])}</code></dd><dt>Archive SHA-256 (operator supplied)</dt><dd><code>{e(r["archive"] or "Not supplied")}</code></dd><dt>Runtime</dt><dd>Untested</dd></dl></details></article>')
        latest_static = sum(count for (_, kind), count in latest["findings"].items() if kind == "static_indicator")
        latest_heuristic = sum(count for (_, kind), count in latest["findings"].items() if kind == "heuristic")
        blocks.append(f'<section class="product"><div class="product-head"><p class="kicker">Recorded artifact scope</p><h3>{e(product)}</h3><p class="scope-label">{e(latest["scope"])}</p><p class="latest">{e(latest_label)}: <strong>{e(latest["version"])}</strong> · {e(latest["date"])}</p>{assessment_badge(latest.get("review"))}<p class="coverage-label">{"Complete static coverage of declared scope" if latest["complete"] and latest["scanned_files"] else "Incomplete or untested static coverage"}</p><div class="evidence-summary"><span class="static_indicator"><strong>{latest_static}</strong> static indicators</span><span class="heuristic"><strong>{latest_heuristic}</strong> heuristics</span></div></div><div class="timeline"><p class="kicker">Version timeline · {len(rows)} recorded {"scan" if len(rows) == 1 else "scans"}</p>' + "".join(reversed(history)) + '</div></section>')
    badge = "SYNTHETIC DEMONSTRATION — FICTIONAL DATA" if demo else "Release monitoring · reviewed assessments"
    options = "".join(f'<option value="{e(rule)}">{e(rule)}</option>' for rule in sorted(rules))
    latest_date = max((r["date"] for r in entries), default="Not yet scanned")
    assessed = sum(r.get("review") is not None for r in entries)
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'"><title>SpyCanary | Release privacy watch</title><link rel="stylesheet" href="{asset_url('style.css')}"><script defer src="{asset_url('filter.js')}"></script></head>
<body><a class="skip" href="#audit-records">Skip to audit records</a><header class="masthead"><div class="brand"><span class="brand-mark" aria-hidden="true">SC</span><strong>SpyCanary</strong><span class="brand-subtitle">Release privacy watch</span></div><nav aria-label="Page sections"><a href="#audit-records">Audit records</a><a href="methodology.html">Methodology &amp; terms</a></nav></header>
<section class="hero" aria-labelledby="hero-title"><div class="hero-text"><p class="kicker">Versioned software investigations</p><h1 id="hero-title">Release privacy watch.</h1><p class="hero-copy">Track coding harness releases, compare technical evidence and inspect reviewed privacy assessments.</p><p class="badge">{badge}</p></div><aside class="scope-note"><p class="kicker">Reviewed assessments</p><h2>{assessed} assessed {"release" if assessed == 1 else "releases"}</h2><p>Low · Moderate · High · Very high. Ratings are evidence-based assessments of spyware-like behavior, not rule counts.</p></aside><div class="overview" aria-label="Archive overview"><div class="metric"><span>Recorded artifact scopes</span><strong>{len(grouped)}</strong><small>Scopes may overlap</small></div><div class="metric"><span>Recorded scans</span><strong>{len(entries)}</strong><small>Immutable report snapshots</small></div><div class="metric"><span>Most recent recorded scan</span><strong class="metric-date">{e(latest_date)}</strong><small>UTC · not a live check</small></div></div></section>
<main><section class="records-heading" id="audit-records"><p class="kicker">Investigation archive</p><h2>Audit records</h2><p>Per-release assessment, evidence and provenance. Static counts are file-rule observations.</p></section><section class="filters" aria-label="Finding filters"><label>Rule ID <select id="rule"><option value="">All rules</option>{options}</select></label><label>Rule priority <select id="severity"><option value="">All levels</option>{"".join(f'<option>{s}</option>' for s in sorted(SEVERITIES | {"unrated"}))}</select></label><label>Evidence class <select id="kind"><option value="">All classes</option><option value="static_indicator">Static indicator</option><option value="heuristic">Heuristic</option></select></label><button id="reset" type="button">Clear filters</button><p id="results" aria-live="polite"></p></section><div class="product-grid">{"".join(blocks) or "<p>No reports ingested. Products have not been tested in this dashboard.</p>"}</div><section id="methodology" class="methodology"><h2>Reading the records</h2><p>Static rule priority is separate from assessed likelihood. Runtime behavior is untested in static records. <a href="methodology.html">Methodology, assessment scale &amp; terms</a>.</p></section></main>
<footer><strong>SpyCanary</strong><span><a href="methodology.html">Methodology &amp; terms</a> · <a href="methodology.html#corrections">Corrections</a></span></footer></body></html>'''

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
    for name in ("style.css","filter.js","methodology.html"):
        shutil.copyfile(BASE / "assets" / name, output / name)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("manifest",type=Path)
    p.add_argument("output",type=Path)
    a = p.parse_args()
    build(a.manifest,a.output)
