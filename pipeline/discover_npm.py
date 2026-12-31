#!/usr/bin/env python3
"""Discover reviewed npm release variants and optionally retain private static audits."""
import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import quote
from urllib.request import Request, build_opener

from audit_allowlist import NoRedirect, MAX_ARCHIVE, extract_tgz, require, token

REGISTRY = "https://registry.npmjs.org/"
PACKAGE = re.compile(r"(@[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9_.-]*\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?\Z")
MAX_METADATA = 2 * 1024 * 1024
MAX_HISTORY = 500
MAX_HISTORY_BYTES = 256 * 1024 * 1024
MAX_REPORT = 64 * 1024 * 1024


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def private_write(path, data):
    with path.open("xb") as f:
        os.chmod(path, 0o600)
        f.write(data)


def read_json(path, limit=MAX_REPORT):
    require(path.is_file() and not path.is_symlink(), "invalid history file")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    require(len(raw) <= limit, "JSON size limit")
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def variant(row):
    require(set(row) == {"artifact_id", "package", "os", "cpu"}, "unexpected allowlist fields")
    require(isinstance(row["package"], str) and PACKAGE.fullmatch(row["package"]), "invalid npm package")
    for key in ("artifact_id", "os", "cpu"):
        token(row[key])
    return row


def metadata(package, version):
    endpoint = REGISTRY + quote(package, safe="@") + "/" + quote(version, safe="")
    with build_opener(NoRedirect()).open(Request(endpoint, headers={"User-Agent": "spycanary-static-audit", "Accept": "application/json"}), timeout=30) as src:
        raw = bytearray()
        deadline = time.monotonic() + 60
        while chunk := src.read(65536):
            require(time.monotonic() <= deadline, "metadata deadline")
            raw.extend(chunk)
            require(len(raw) <= MAX_METADATA, "metadata size limit")
    return json.loads(raw)


def candidate(row, meta):
    require(isinstance(meta,dict),"malformed registry metadata")
    require(meta.get("name") == row["package"], "registry package identity mismatch")
    version = meta.get("version")
    require(isinstance(version, str) and VERSION.fullmatch(version) and len(version) <= 96, "invalid registry version")
    require(meta.get("os") == [row["os"]] and meta.get("cpu") == [row["cpu"]], "registry platform mismatch")
    package = row["package"]
    url = REGISTRY + package + "/-/" + package.split("/")[-1] + "-" + version + ".tgz"
    dist = meta["dist"]
    require(dist["tarball"] == url, "unexpected registry archive URL")
    integrity = dist["integrity"]
    require(isinstance(integrity, str) and integrity.startswith("sha512-"), "SHA512 SRI required")
    digest = base64.b64decode(integrity[7:], validate=True)
    require(len(digest) == 64 and "sha512-" + base64.b64encode(digest).decode() == integrity, "invalid SHA512 SRI")
    return {**row, "version": version, "source_url": url, "registry_integrity": integrity, "scope": "verified-tgz-all-regular-members"}


def discover(row):
    latest = candidate(row, metadata(row["package"], "latest"))
    pinned = candidate(row, metadata(row["package"], latest["version"]))
    require(latest == pinned, "latest and exact version metadata differ")
    return pinned


def fetch_archive(c, path):
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    count = 0
    with build_opener(NoRedirect()).open(Request(c["source_url"], headers={"User-Agent": "spycanary-static-audit"}), timeout=30) as src, path.open("xb") as dst:
        os.chmod(path, 0o600)
        deadline = time.monotonic() + 300
        while chunk := src.read(65536):
            require(time.monotonic() <= deadline, "archive download deadline")
            count += len(chunk)
            require(count <= MAX_ARCHIVE, "archive byte limit")
            h256.update(chunk)
            h512.update(chunk)
            dst.write(chunk)
    require("sha512-" + base64.b64encode(h512.digest()).decode() == c["registry_integrity"], "registry SHA512 integrity mismatch")
    return h256.hexdigest()


def history_entries(history, artifact):
    root = history / artifact
    if not root.exists():
        return []
    require(root.is_dir() and not root.is_symlink(), "invalid history root")
    result = []
    total = 0
    for i, p in enumerate(root.iterdir()):
        require(i < MAX_HISTORY, "history entry limit")
        if p.name.startswith("."):
            continue
        require(p.is_dir() and not p.is_symlink() and VERSION.fullmatch(p.name), "invalid history entry")
        m, _ = read_json(p / "receipt.json", MAX_METADATA)
        require(m["artifact_id"] == artifact and m["version"] == p.name, "history identity mismatch")
        total += (p / "report.json").stat().st_size
        require(total <= MAX_HISTORY_BYTES, "history verification byte limit")
        _, digest = read_json(p / "report.json")
        require(digest == m["report_sha256"], "history report hash mismatch")
        result.append((m, p))
    return sorted(result, key=lambda v: (v[0]["scanned_at"], v[0]["version"]))


def check_existing(c, entries):
    for entry, path in entries:
        if entry["version"] == c["version"]:
            require(all(entry[k] == v for k, v in c.items()), "immutable version metadata mismatch")
            return path
    return None


def record(c, history, scanner, entries):
    root = history / c["artifact_id"]
    root.mkdir(mode=0o700, exist_ok=True)
    require(root.is_dir() and not root.is_symlink(), "invalid history root")
    final = root / c["version"]
    require(not final.exists(), "history already exists")
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=root) as tmp:
        stage = Path(tmp)
        archive = stage / "artifact.tgz"
        digest = fetch_archive(c, archive)
        target = stage / "members"
        extract_tgz(archive, target)
        report = stage / "report.json"
        with report.open("xb") as out:
            os.chmod(report, 0o600)
            subprocess.run([str(scanner), "scan", str(target), "--artifact-id", c["artifact_id"], "--version", c["version"], "--source-url", c["source_url"], "--archive-sha256", digest], check=True, timeout=300, stdout=out, cwd=stage)
        v, report_hash = read_json(report)
        require(v["schema_version"] == 1 and v["coverage"]["complete"] and v["coverage"]["scanned_files"] > 0, "incomplete archive scan")
        require(v["provenance"] == {"artifact_id": c["artifact_id"], "version": c["version"], "source_url": c["source_url"], "archive_sha256": digest}, "scanner provenance mismatch")
        receipt = {**c, "archive_sha256": digest, "report_sha256": report_hash, "scanned_at": utc_now()}
        private_write(stage / "receipt.json", canonical(receipt))
        if entries:
            previous, prior_path = entries[-1]
            with (stage / "diff.json").open("xb") as out:
                os.chmod(stage / "diff.json", 0o600)
                subprocess.run([str(scanner), "diff", str(prior_path / "report.json"), str(report)], check=True, timeout=60, stdout=out, cwd=stage)
            receipt["compared_to_version"] = previous["version"]
            (stage / "receipt.json").unlink()
            private_write(stage / "receipt.json", canonical(receipt))
        # Separate prepared directory guarantees no artifact bytes are retained.
        prepared = stage / "evidence"
        prepared.mkdir(mode=0o700)
        for name in ("receipt.json", "report.json", "diff.json"):
            if (stage / name).exists():
                (stage / name).rename(prepared / name)
        require(not final.exists(), "history already exists")
        prepared.rename(final)
    return receipt


def run(allowlist, history, scanner=None):
    m, _ = read_json(allowlist, MAX_METADATA)
    require(m.get("schema_version") == 1 and isinstance(m.get("variants"), list) and 0 < len(m["variants"]) <= 20, "reviewed nonempty npm allowlist required")
    rows = [variant(r) for r in m["variants"]]
    require(len({r["artifact_id"] for r in rows}) == len(rows), "duplicate artifact identity")
    history = history.resolve()
    if scanner is not None:
        scanner = scanner.resolve()
        require(scanner.is_file(), "explicit locally built scanner required")
        history.mkdir(mode=0o700, exist_ok=True)
    status = []
    for row in rows:
        r = {"artifact_id": row["artifact_id"], "checked_at": utc_now()}
        try:
            r["stage"] = "history_verification"
            entries = history_entries(history, row["artifact_id"])
            r["last_good_version"] = entries[-1][0]["version"] if entries else None
            r["last_good_scanned_at"] = entries[-1][0]["scanned_at"] if entries else None
            r["stage"] = "registry_metadata"
            c = discover(row)
            r["candidate_version"] = c["version"]
            r["candidate"] = c
            r["stage"] = "history_identity"
            existing = check_existing(c, entries)
            if existing:
                r["status"] = "unchanged"
            elif scanner is None:
                r["status"] = "new_version_discovered_not_audited"
            else:
                r["stage"] = "private_audit"
                r["receipt"] = record(c, history, scanner, entries)
                r["status"] = "audited_private"
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
            r["status"] = "error_last_good_retained"
        if r["status"] != "error_last_good_retained":
            r.pop("stage", None)
        status.append(r)
    return {"schema_version": 1, "mode": "private_audit" if scanner else "discovery_only", "results": status}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("allowlist", type=Path)
    p.add_argument("history", type=Path)
    p.add_argument("--audit", type=Path, metavar="LOCALLY_BUILT_SCANNER", help="explicitly audit new candidates into private versioned history")
    a = p.parse_args()
    print(canonical(run(a.allowlist, a.history, a.audit)).decode(), end="")
