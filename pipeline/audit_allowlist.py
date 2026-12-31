#!/usr/bin/env python3
"""Download exact reviewed artifacts; inspect only, never execute package contents."""
import argparse
import base64
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
import tarfile
from urllib.request import Request, build_opener, HTTPRedirectHandler
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dashboard"))
from build import build, require, token, public_url, sha

MAX_ARCHIVE = 512 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
MAX_FILE = 512 * 1024 * 1024
MAX_ENTRIES = 20000

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("redirect forbidden; review final immutable URL separately")

def download(url, expected, path, integrity=None):
    h = hashlib.sha256()
    h512 = hashlib.sha512()
    size = 0
    with build_opener(NoRedirect()).open(Request(public_url(url), headers={"User-Agent":"spycanary-static-audit"}),timeout=30) as source, path.open("xb") as dest:
        while chunk := source.read(65536):
            size += len(chunk)
            require(size <= MAX_ARCHIVE, "archive byte limit")
            h.update(chunk)
            h512.update(chunk)
            dest.write(chunk)
    require(h.hexdigest() == sha(expected), "archive SHA-256 mismatch")
    if integrity is not None:
        actual = "sha512-" + base64.b64encode(h512.digest()).decode("ascii")
        require(integrity == actual, "registry SHA-512 integrity mismatch")

def safe_member(name, seen):
    p = PurePosixPath(name)
    require(not p.is_absolute() and len(p.parts) <= 32 and p.parts and all(x not in ("", ".", "..") for x in name.rstrip("/").split("/")) and chr(92) not in name and ":" not in name and all(ord(c)>=32 for c in name), "unsafe archive path")
    normalized = name.rstrip("/").casefold()
    require(normalized not in seen, "duplicate archive member")
    seen.add(normalized)
    return p

def extract_tgz(archive, target, checkpoint=None):
    """Strict regular USTAR members; remove partial output on any failure."""
    if checkpoint is not None:
        require(checkpoint(), "fixture reservation revoked")
    target.mkdir(mode=0o700)
    try:
        _extract_tgz_into(archive, target, checkpoint)
        if checkpoint is not None:
            require(checkpoint(), "fixture reservation revoked")
    except BaseException:
        shutil.rmtree(target)
        raise


def _extract_tgz_into(archive, target, checkpoint):
    seen = set()
    expanded = 0
    entries = 0
    total = 0
    max_expanded = MAX_TOTAL + MAX_ENTRIES * 2048 + 1024 * 1024
    with gzip.open(archive, "rb") as src:
        def read(count, *, exact=True):
            nonlocal expanded
            if checkpoint is not None:
                require(checkpoint(), "fixture reservation revoked")
            data = src.read(count)
            expanded += len(data)
            require(expanded <= max_expanded, "expanded tar stream limit")
            if exact:
                require(len(data) == count, "truncated tar stream")
            return data
        while True:
            header = read(512)
            if header == bytes(512):
                require(read(512) == bytes(512), "missing tar end marker")
                while tail := read(65536, exact=False):
                    require(not any(tail), "unexpected tar trailing data")
                break
            item = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            entries += 1
            require(entries <= MAX_ENTRIES and item.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE), "unsupported tar member type or entry limit")
            path = target.joinpath(*safe_member(item.name, seen).parts)
            require(item.size >= 0 and item.size <= MAX_FILE, "tar member size limit")
            if item.isdir():
                require(item.size == 0, "directory payload forbidden")
                path.mkdir(parents=True, exist_ok=True, mode=0o700)
                continue
            total += item.size
            require(total <= MAX_TOTAL, "decompressed tar payload limit")
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with path.open("xb") as dst:
                os.chmod(path, 0o600)
                remaining = item.size
                while remaining:
                    chunk = read(min(remaining, 65536))
                    dst.write(chunk)
                    remaining -= len(chunk)
            pad = read((-item.size) % 512)
            require(not any(pad), "nonzero tar padding")

def extract_zip(archive, target):
    """Only regular members, no symlinks, path traversal, special files or execution."""
    target.mkdir(mode=0o700)
    seen = set()
    total = 0
    with zipfile.ZipFile(archive) as z:
        items = z.infolist()
        require(len(items) <= MAX_ENTRIES, "zip entry limit")
        for item in items:
            name = item.filename
            require(name == item.orig_filename, "invalid ZIP member name")
            p = safe_member(name, seen)
            mode = (item.external_attr >> 16) & 0xffff
            file_type = stat.S_IFMT(mode)
            require(file_type in (0,stat.S_IFREG,stat.S_IFDIR) and not item.flag_bits & 1, "unsafe or encrypted zip member")
            output = target.joinpath(*p.parts)
            if item.is_dir():
                require(file_type in (0,stat.S_IFDIR), "directory type mismatch")
                output.mkdir(parents=True,exist_ok=True,mode=0o700)
                continue
            require(file_type in (0,stat.S_IFREG) and item.file_size <= MAX_FILE, "member type/size limit")
            output.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            size = 0
            with z.open(item) as src, output.open("xb") as dst:
                os.chmod(output,0o600)
                while chunk := src.read(65536):
                    size += len(chunk)
                    total += len(chunk)
                    require(size <= MAX_FILE and total <= MAX_TOTAL, "decompressed byte limit")
                    dst.write(chunk)
            require(size == item.file_size,"zip member size mismatch")

def run(allowlist, output, scanner, evidence_dir=None):
    if evidence_dir is not None:
        evidence_dir = evidence_dir.resolve()
        public = output.resolve()
        require(not evidence_dir.exists() and evidence_dir != public and evidence_dir not in public.parents and public not in evidence_dir.parents, "private evidence directory must be new and separate from public output")
    m = json.loads(allowlist.read_text())
    require(m["schema_version"] == 1 and m["packages"], "reviewed package allowlist required")
    require(len(m["packages"]) <= 20, "package count limit")
    require(scanner.is_file() and scanner.is_absolute(), "explicit locally built scanner binary required")
    with tempfile.TemporaryDirectory(prefix="spycanary-") as tmp:
        root = Path(tmp)
        reports = []
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for i, package in enumerate(m["packages"]):
            artifact = token(package["artifact_id"])
            version = token(package["version"])
            url = public_url(package["source_url"])
            expected = sha(package["archive_sha256"])
            archive = root / f"package-{i}"
            download(url, expected, archive, package.get("registry_integrity"))
            scope = package["scope"]
            if scope == "zip-regular-members-v1":
                target = root / f"members-{i}"
                extract_zip(archive,target)
            elif scope == "tgz-regular-members-v1":
                target = root / f"members-{i}"
                extract_tgz(archive,target)
            elif scope == "file-bytes-v1":
                target = archive
            else:
                raise ValueError("unsupported inspection scope")
            report = root / f"report-{i}.json"
            with report.open("xb") as out:
                subprocess.run([str(scanner),"scan",str(target),"--artifact-id",artifact,"--version",version,"--source-url",url,"--archive-sha256",expected],stdout=out,check=True,timeout=300,cwd=root)
            reports.append({"report":report.name,"report_sha256":hashlib.sha256(report.read_bytes()).hexdigest(),"artifact_id":artifact,"version":version,"scanned_at":stamp,"source_url":url,"archive_sha256":expected,"scope":scope})
        manifest = root / "manifest.json"
        manifest.write_text(json.dumps({"schema_version":1,"synthetic":False,"rule_severity":m["rule_severity"],"reports":reports}))
        build(manifest,output)
        if evidence_dir is not None:
            evidence_dir.mkdir(mode=0o700, parents=False)
            for p in [manifest] + [root / row["report"] for row in reports]:
                dest = evidence_dir / p.name
                with p.open("rb") as src, dest.open("xb") as dst:
                    os.chmod(dest,0o600)
                    shutil.copyfileobj(src,dst)

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("allowlist",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("scanner",type=Path)
    p.add_argument("--private-evidence-dir", type=Path, help="optional new local directory for original reports and manifest; never publish")
    a=p.parse_args()
    run(a.allowlist,a.output,a.scanner.resolve(),a.private_evidence_dir)
