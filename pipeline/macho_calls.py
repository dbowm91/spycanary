"""Optional local Apple LLVM Mach-O import and direct branch evidence."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import tempfile

from capa_scan import Incomplete, MAX_ARTIFACT, MAX_TOOL, run_tool, snapshot

VERSION = "Apple LLVM version 21.0.0"
TIMEOUT = 10
MAGIC = b"\xcf\xfa\xed\xfe"
MAX_IMPORTS = 4096
MAX_BRANCHES = 16384
SYMBOL = r"[_A-Za-z.$][_A-Za-z0-9.$@?]{0,255}"
UNDEFINED = re.compile(r"[0-9a-fA-F]{16}\s+\*UND\*\s+(" + SYMBOL + r")")
BRANCH = re.compile(r"([0-9a-fA-F]{8,16}):\s+(?:bl|b)\s+0x[0-9a-fA-F]+\s+; symbol stub for: (" + SYMBOL + r")")


def supported(sample):
    """Recognize only thin native ARM64 executable and bound command envelope."""
    with sample.open("rb") as source:
        header = source.read(32)
        if len(header) != 32 or header[:4] != MAGIC:
            return False
        cpu, subtype, kind, count, size, _, _ = struct.unpack_from("<7I", header, 4)
        if (cpu, subtype, kind) != (0x0100000C, 0, 2):
            return False
        if not 0 < count <= 1024 or not count * 8 <= size <= sample.stat().st_size - 32:
            return False
        remaining = size
        for _ in range(count):
            command = source.read(8)
            if len(command) != 8:
                return False
            length = struct.unpack_from("<I", command, 4)[0]
            if length < 8 or length % 8 or length > remaining:
                return False
            source.seek(length - 8, 1)
            remaining -= length
        return remaining == 0


def prepare_tool(path, expected, work):
    tool = work / "llvm-objdump"
    digest = snapshot(path, tool, MAX_TOOL, 0o500)
    if digest != expected:
        raise Incomplete("tool_digest_mismatch")
    code, stdout, stderr = run_tool([str(tool), "--version"], work, TIMEOUT)
    if code or stderr.strip() or stdout.splitlines()[:1] != [VERSION.encode()]:
        raise Incomplete("tool_version_mismatch")
    return tool, digest


def normalize(raw):
    text = raw.decode("utf-8", errors="strict")
    if text.count("\nSYMBOL TABLE:\n") != 1 or "\n(__TEXT,__text) section\n" not in text:
        raise Incomplete("missing_tool_sections")
    code, table = text.split("\nSYMBOL TABLE:\n")
    imports = set()
    for line in table.splitlines():
        if "*UND*" in line:
            matched = UNDEFINED.fullmatch(line)
            if matched is None:
                raise Incomplete("unrecognized_import")
            imports.add(matched[1])
            if len(imports) > MAX_IMPORTS:
                raise Incomplete("import_limit")
    branches = Counter()
    positions = set()
    for line in code.splitlines():
        match = BRANCH.fullmatch(line)
        if match:
            address, symbol = int(match[1], 16), match[2]
            if address in positions or symbol not in imports or len(positions) >= MAX_BRANCHES:
                raise Incomplete("ambiguous_or_bounded_branch")
            positions.add(address)
            branches[symbol] += 1
    return [{"symbol": name, "direct_stub_branches": branches[name]} for name in sorted(imports)]


def scan(path, tool, directory, tool_digest):
    result = {"artifact_sha256": None, "tool_sha256": tool_digest, "version": VERSION,
              "scope": "thin_arm64_executable_imports_and_annotated_text_branches",
              "status": "incomplete", "findings": None,
              "whole_artifact_coverage": "not_established", "runtime_behavior": "untested",
              "data_flow": "not_established", "data_transfer": "not_established"}
    with tempfile.TemporaryDirectory(dir=directory, prefix="macho-") as scratch:
        work = Path(scratch)
        sample = work / "sample"
        try:
            result["artifact_sha256"] = snapshot(path, sample, MAX_ARTIFACT, 0o400)
            if not supported(sample):
                result.update(status="unsupported", reason="unsupported_or_malformed_format")
                return result
            code, raw, stderr = run_tool([str(tool), "--macho", "--syms", "--disassemble",
                                          "--symbolize-operands", "--no-show-raw-insn", "sample"],
                                         work, TIMEOUT)
            if code or stderr.strip():
                raise Incomplete("tool_failure")
            with sample.open("rb") as handle:
                after = handle.read(MAX_ARTIFACT + 1)
            if len(after) > MAX_ARTIFACT or hashlib.sha256(after).hexdigest() != result["artifact_sha256"]:
                raise Incomplete("sample_changed")
            result.update(status="import_branch_scan_completed", findings=normalize(raw))
        except Incomplete as exc:
            result["reason"] = str(exc)
        except (OSError, ValueError, RecursionError):
            result["reason"] = "input_or_report_error"
    return result


def compare(before, after):
    if (before["status"] != "import_branch_scan_completed"
        or after["status"] != before["status"] or after["tool_sha256"] != before["tool_sha256"]
        or after["artifact_sha256"] == before["artifact_sha256"]):
        return None
    a = {r["symbol"]: r["direct_stub_branches"] for r in before["findings"]}
    b = {r["symbol"]: r["direct_stub_branches"] for r in after["findings"]}
    return [{"symbol": name, "baseline_branches": a.get(name), "candidate_branches": b.get(name)}
            for name in sorted(a.keys() | b.keys()) if a.get(name) != b.get(name)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-objdump", type=Path, required=True)
    parser.add_argument("--llvm-objdump-sha256", required=True)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{64}", args.llvm_objdump_sha256):
        parser.error("invalid tool digest")
    report = {"schema_version": 1, "baseline": None, "candidate": None, "delta": None}
    try:
        with tempfile.TemporaryDirectory(prefix="spycanary-macho-") as directory:
            root = Path(directory)
            tool, digest = prepare_tool(args.llvm_objdump, args.llvm_objdump_sha256, root)
            report["baseline"] = scan(args.baseline, tool, root, digest)
            if args.candidate:
                report["candidate"] = scan(args.candidate, tool, root, digest)
                report["delta"] = compare(report["baseline"], report["candidate"])
    except (OSError, Incomplete):
        report["error"] = "tool_unavailable_or_unverified"
    print(json.dumps(report, sort_keys=True))
    return int("error" in report or any(r and r["status"] != "import_branch_scan_completed"
                                       for r in (report["baseline"], report["candidate"])))


if __name__ == "__main__":
    raise SystemExit(main())
