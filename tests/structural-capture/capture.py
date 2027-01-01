#!/usr/bin/env python3
"""Fixed first-party ELF import evidence; never executes the inspected files."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile

ROOT = Path("/opt/structural")
TOOL = Path("/usr/bin/readelf")
COMPILER = Path("/usr/bin/gcc")
IMAGE = "sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
LIMIT = 1024 * 1024
MAX_SYMBOLS = 4096
MAX_BINARY = 16 * 1024 * 1024
CLASSES = {"file_open": {"open"}, "file_read": {"read"},
           "socket_create": {"socket"}, "socket_connect": {"connect"}}
HEADER = re.compile(r"Symbol table '\.dynsym' contains ([0-9]+) entries:")
ROW = re.compile(r"\s*([0-9]+):\s+([0-9a-fA-F]+)\s+([0-9]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.+))?")
NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_.$]{0,127})(?:@[A-Za-z0-9_.]{1,64}(?: \([0-9]+\))?)?")


class Refusal(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def digest(path, cap=MAX_BINARY):
    require(path.is_file() and 0 < path.stat().st_size <= cap, "file_bound")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        count = 0
        while chunk := stream.read(65536):
            count += len(chunk)
            require(count <= cap, "file_bound")
            h.update(chunk)
    return h.hexdigest()


def run_tool(argv):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=err, timeout=5, check=False,
                                    env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Refusal("analyzer_unavailable") from exc
        require(result.returncode == 0 and err.tell() == 0, "analyzer_refused")
        require(0 < out.tell() <= LIMIT, "output_bound")
        out.seek(0)
        raw = out.read(LIMIT + 1)
        require(len(raw) <= LIMIT and raw.endswith(b"\n"), "incomplete_output")
        return raw


def parse(raw):
    require(0 < len(raw) <= LIMIT and raw.endswith(b"\n"), "incomplete_output")
    try:
        rows = raw.decode("ascii", errors="strict").splitlines()
    except UnicodeError as exc:
        raise Refusal("encoding") from exc
    lines = [row for row in rows if row.strip()]
    require(len(lines) >= 3, "missing_dynsym")
    h = HEADER.fullmatch(lines[0])
    require(h is not None, "missing_dynsym")
    require(h[1].isdigit() and len(h[1]) <= 4, "symbol_bound")
    count = int(h[1])
    require(1 <= count <= MAX_SYMBOLS and len(lines) == count + 2, "symbol_count")
    require(lines[1].split() == ["Num:", "Value", "Size", "Type", "Bind", "Vis", "Ndx", "Name"],
            "column_contract")
    imports = set()
    for index, line in enumerate(lines[2:]):
        m = ROW.fullmatch(line.rstrip())
        require(m is not None and len(m[1]) <= 4 and int(m[1]) == index, "symbol_row")
        if index == 0:
            require(m[7] == "UND" and not m[8], "null_symbol")
            continue
        if m[7] == "UND":
            name = NAME.fullmatch(m[8] or "")
            require(name is not None, "unsupported_import_name")
            if m[4] == "FUNC":
                imports.add(name[1])
    return {"dynamic_symbol_rows": count, "undefined_function_names": len(imports),
            "classes": {name: len(symbols & imports) for name, symbols in CLASSES.items()}}


def inspect(path):
    with path.open("rb") as stream:
        require(stream.read(4) == b"\x7fELF", "unsupported_format")
    identity = digest(path)
    raw = run_tool([str(TOOL), "--wide", "--dyn-syms", "--", str(path)])
    result = parse(raw)
    require(digest(path) == identity, "artifact_changed")
    return {"artifact_sha256": identity, "analyzer_output_sha256": hashlib.sha256(raw).hexdigest(),
            **result}, raw


def refused(call):
    try:
        call()
    except Refusal as exc:
        return {"status": "incomplete_or_refused", "reason": str(exc), "classes": None}
    raise AssertionError("negative fixture accepted")


def main():
    require(os.geteuid() != 0, "root_not_allowed")
    require(Path("/proc/net/route").read_text().count("\n") == 1, "route_present")
    require(set(os.listdir("/sys/class/net")) == {"lo"}, "interface_present")
    status = Path("/proc/self/status").read_text()
    require(re.search(r"^CapEff:\s+0+$", status, re.M) is not None, "capability_present")
    require(os.statvfs(ROOT).f_flag & os.ST_RDONLY, "writable_root")
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    tool_version = run_tool([str(TOOL), "--version"]).splitlines()[0].decode("ascii")
    compiler_version = run_tool([str(COMPILER), "--version"]).splitlines()[0].decode("ascii")
    require(tool_version.startswith("GNU readelf") and compiler_version.startswith("gcc"), "unexpected_tool")
    results = {}
    for name in ("baseline", "candidate"):
        result, raw = inspect(ROOT / name)
        result["source_sha256"] = digest(ROOT / (name + ".c"))
        results[name] = result
        require(result["classes"]["file_open"] == 1 and result["classes"]["file_read"] == 1, "file_control")
    require(results["baseline"]["classes"]["socket_create"] == 0 and
            results["baseline"]["classes"]["socket_connect"] == 0, "decoy_control")
    require(results["candidate"]["classes"]["socket_create"] == 1 and
            results["candidate"]["classes"]["socket_connect"] == 1, "candidate_control")
    require(results["baseline"]["artifact_sha256"] != results["candidate"]["artifact_sha256"], "same_artifact")
    with tempfile.TemporaryDirectory() as temp:
        truncated = Path(temp) / "truncated"
        truncated.write_bytes((ROOT / "candidate").read_bytes()[:64])
        negative = [refused(lambda: inspect(truncated)),
                    refused(lambda: parse(raw[:-1])),
                    refused(lambda: parse(raw + b"unexpected\n")),
                    refused(lambda: parse(b"Symbol table '.dynsym' contains 99999 entries:\n"))]
    collector = {"image_sha256": IMAGE.removeprefix("sha256:"),
                 "analyzer_sha256": digest(TOOL.resolve()),
                 "compiler_sha256": digest(COMPILER.resolve()),
                 "fixture_sha256": digest(Path(__file__))}
    observations = {}
    for name, result in results.items():
        observations[name] = {
            "artifact_sha256": result["artifact_sha256"],
            "source_sha256": result["source_sha256"],
            "collector": collector,
            "coverage": {"status": "complete", "scope": "dynamic_undefined_function_imports_only"},
            "evidence": {key: value for key, value in result.items()
                         if key not in {"artifact_sha256", "source_sha256"}},
        }
    print(json.dumps({"analyzer_version": tool_version, "compiler_version": compiler_version,
                      "negative_controls": negative}, sort_keys=True), file=sys.stderr)
    print(json.dumps({"schema_version": 1, "source_kind": "synthetic_elf_import_comparison",
                      **observations}, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Refusal as exc:
        print(json.dumps({"status": "incomplete_or_refused", "reason": str(exc), "classes": None}))
        raise SystemExit(1)
