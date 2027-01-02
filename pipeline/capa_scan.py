"""Optional local capa static capability scan; no target execution or acquisition."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import tempfile
import time

VERSION = "10.0.0"
MAX_ARTIFACT = 32 * 1024 * 1024
MAX_TOOL = 128 * 1024 * 1024
MAX_OUTPUT = 8 * 1024 * 1024
MAX_STDERR = 64 * 1024
TIMEOUT = 120


class Incomplete(ValueError):
    pass


def snapshot(path, dest, limit, mode):
    """Copy only a regular bounded input to an exclusively owned private file."""
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        before = os.fstat(src.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise Incomplete("input_limit_or_type")
        size = 0
        with dest.open("xb") as out:
            while block := src.read(65536):
                size += len(block)
                if size > limit:
                    raise Incomplete("input_limit_or_type")
                digest.update(block)
                out.write(block)
        after = os.fstat(src.fileno())
        if (size, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise Incomplete("input_changed")
    dest.chmod(mode)
    return digest.hexdigest()


def run_tool(args, directory, timeout):
    """Drain both pipes under shared time and output ceilings; reap owned group."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(directory), "TMPDIR": str(directory),
           "XDG_CACHE_HOME": str(directory / "cache"), "LC_ALL": "C"}
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc, selectors.DefaultSelector() as streams:
        buffers = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        for pipe in buffers:
            streams.register(pipe, selectors.EVENT_READ)
        try:
            while streams.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Incomplete("timeout")
                for key, _ in streams.select(remaining):
                    data = os.read(key.fd, 65536)
                    if not data:
                        streams.unregister(key.fileobj)
                        continue
                    buf = buffers[key.fileobj]
                    buf.extend(data)
                    if len(buf) > (MAX_OUTPUT if key.fileobj == proc.stdout else MAX_STDERR):
                        raise Incomplete("output_limit")
            try:
                code = proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise Incomplete("timeout") from exc
            return code, bytes(buffers[proc.stdout]), bytes(buffers[proc.stderr])
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise


PROFILES = {"elf": "linux", "pe": "windows"}


def native_format(sample):
    with sample.open("rb") as handle:
        header = handle.read(64)
        if len(header) < 64:
            return None
        if (header[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<HH", header, 16)[0] in (2, 3) and
            struct.unpack_from("<H", header, 18)[0] == 62):
            return "elf"
        if header[:2] != b"MZ":
            return None
        offset = struct.unpack_from("<I", header, 60)[0]
        if not 64 <= offset <= sample.stat().st_size - 24:
            return None
        handle.seek(offset)
        coff = handle.read(24)
        if len(coff) != 24 or coff[:4] != b"PE\0\0":
            return None
        machine, sections, _, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", coff, 4)
        if machine != 0x8664 or not sections or not flags & 2 or optional_size < 112:
            return None
        optional = handle.read(optional_size)
        if len(optional) != optional_size or struct.unpack_from("<H", optional)[0] != 0x20b:
            return None
        directories = struct.unpack_from("<I", optional, 108)[0]
        if directories > (optional_size - 112) // 8:
            return None
        if directories > 14 and any(struct.unpack_from("<II", optional, 112 + 14 * 8)):
            return None  # Managed .NET needs a separately qualified backend.
        return "pe"


def normalize(raw, artifact_sha256, native="elf"):
    doc = json.loads(raw)
    meta = doc["meta"]
    analysis = meta["analysis"]
    if (meta["version"], meta["flavor"], meta["sample"]["sha256"],
        analysis["format"], analysis["arch"], analysis["os"], analysis["extractor"]) != (
        VERSION, "static", artifact_sha256, native, "amd64", PROFILES[native], "VivisectFeatureExtractor"
    ):
        raise Incomplete("report_identity_mismatch")
    rules = doc["rules"]
    if not isinstance(rules, dict) or len(rules) > 4096:
        raise Incomplete("invalid_report")
    findings, limitations = [], []
    for name, rule in sorted(rules.items()):
        info = rule["meta"]
        namespace = info.get("namespace", "")
        matches = rule["matches"]
        if (name != info["name"] or not isinstance(name, str) or
            not isinstance(namespace, str) or len(name) > 256 or len(namespace) > 256 or
            not name.isprintable() or (namespace and not namespace.isprintable()) or
            not isinstance(matches, list) or not matches):
            raise Incomplete("invalid_report")
        if namespace.startswith("internal/limitation/"):
            limitations.append(name)
        elif not info["lib"] and not info["is_subscope_rule"]:
            findings.append({"rule": name, "namespace": namespace, "matches": len(matches)})
    return findings, limitations


def scan(path, tool, directory, timeout, tool_sha256):
    result = {"artifact_sha256": None, "tool_sha256": tool_sha256,
              "coverage": "incomplete", "reason": None, "findings": None, "native_format": None,
              "limitations": [], "runtime_behavior": "untested", "data_transfer": "not_established"}
    with tempfile.TemporaryDirectory(dir=directory, prefix="artifact-") as scratch:
        work = Path(scratch)
        sample = work / "sample"
        try:
            result["artifact_sha256"] = snapshot(path, sample, MAX_ARTIFACT, 0o400)
            native = native_format(sample)
            if native is None:
                result.update(coverage="unsupported", reason="unsupported_format")
                return result
            result["native_format"] = native
            code, raw, stderr = run_tool([str(tool), "-q", "-j", "-f", native, "-b",
                                      "vivisect", str(sample)], work, timeout)
            if code in (16, 17, 18):
                result.update(coverage="unsupported", reason="tool_unsupported")
                return result
            if code != 0 or stderr.strip():
                raise Incomplete("tool_failure")
            with sample.open("rb") as handle:
                after = handle.read(MAX_ARTIFACT + 1)
            if len(after) > MAX_ARTIFACT or hashlib.sha256(after).hexdigest() != result["artifact_sha256"]:
                raise Incomplete("sample_changed")
            findings, limitations = normalize(raw, result["artifact_sha256"], native)
            result.update(coverage="incomplete" if limitations else "analyzer_completed",
                          reason="tool_limitations" if limitations else None,
                          findings=findings, limitations=limitations)
        except Incomplete as exc:
            result["reason"] = str(exc)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            result["reason"] = "input_or_report_error"
    return result


def compare(baseline, candidate):
    if (baseline["coverage"] != "analyzer_completed" or candidate["coverage"] != "analyzer_completed"
        or baseline["tool_sha256"] != candidate["tool_sha256"] or
        baseline["native_format"] != candidate["native_format"] or
        baseline["artifact_sha256"] == candidate["artifact_sha256"]):
        return None
    def counts(report):
        return {(item["namespace"], item["rule"]): item["matches"] for item in report["findings"]}
    before, after = counts(baseline), counts(candidate)
    return [{"namespace": ns, "rule": name, "baseline_matches": before.get((ns, name), 0),
             "candidate_matches": after.get((ns, name), 0)}
            for ns, name in sorted(before.keys() | after.keys())
            if before.get((ns, name), 0) != after.get((ns, name), 0)]


def prepare_tool(path, expected_sha256, work, timeout):
    tool = work / "capa"
    digest = snapshot(path, tool, MAX_TOOL, 0o500)
    if digest != expected_sha256:
        raise Incomplete("tool_digest_mismatch")
    code, raw, _ = run_tool([str(tool), "--version"], work, timeout)
    if code or raw.strip() != f"capa {VERSION}".encode():
        raise Incomplete("tool_version_mismatch")
    return tool, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capa", required=True, type=Path)
    parser.add_argument("--capa-sha256", required=True)
    parser.add_argument("--timeout", type=int, default=TIMEOUT)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", nargs="?", type=Path)
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{64}", args.capa_sha256) or not 1 <= args.timeout <= TIMEOUT:
        parser.error("invalid tool digest or timeout")
    report = {"schema_version": 1, "analyzer": "capa", "version": VERSION,
              "backend": "vivisect", "whole_artifact_coverage": "not_established",
              "malicious_intent": "not_established", "baseline": None, "candidate": None,
              "delta": None}
    try:
        with tempfile.TemporaryDirectory(prefix="spycanary-capa-") as directory:
            work = Path(directory).resolve()
            tool, digest = prepare_tool(args.capa, args.capa_sha256, work, args.timeout)
            report["baseline"] = scan(args.baseline, tool, work, args.timeout, digest)
            if args.candidate:
                report["candidate"] = scan(args.candidate, tool, work, args.timeout, digest)
                report["delta"] = compare(report["baseline"], report["candidate"])
    except Incomplete as exc:
        report["error"] = str(exc)
    except OSError:
        report["error"] = "tool_unavailable"
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 1 if ("error" in report or any(item and item["coverage"] != "analyzer_completed"
                                         for item in (report["baseline"], report["candidate"]))) else 0


if __name__ == "__main__":
    raise SystemExit(main())
