#!/usr/bin/env python3
"""Bounded direct-call witness for fixed, self-authored x86-64 ELF fixtures."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import sys

# Load only the shipped, trusted capture helper, even in isolated Python mode.
spec = importlib.util.spec_from_file_location("capture", Path(__file__).with_name("capture.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

TOOL = Path("/usr/bin/objdump")
NAMES = ("main", "read_demo", "relay_demo", "emit_demo")
EXTERNAL = {"open@plt": "file_open", "read@plt": "file_read",
            "close@plt": "file_close", "puts@plt": "console_output"}
HEADER = re.compile(r"([0-9a-f]{1,16}) <([A-Za-z_][A-Za-z0-9_]{0,63})>:")
ROW = re.compile(r"\s*([0-9a-f]{1,16}):\s+([a-z][a-z0-9]{0,15})(?:\s+(.*?))?\s*")
CALL = re.compile(r"([0-9a-f]{1,16}) <([A-Za-z_][A-Za-z0-9_@]{0,63})>")
# Deliberately closed instruction vocabulary for these branchless fixtures.
STRAIGHT = {"push", "pop", "mov", "movb", "movl", "movq", "lea", "sub",
            "add", "xor", "nop", "endbr64", "leave", "ret", "call", "callq"}
LIMIT = capture.LIMIT


def parse_function(raw, expected):
    capture.require(0 < len(raw) <= LIMIT and raw.endswith(b"\n"), "incomplete_disassembly")
    try:
        lines = raw.decode("ascii", errors="strict").splitlines()
    except UnicodeError as exc:
        raise capture.Refusal("encoding") from exc
    headers = [(i, HEADER.fullmatch(line.strip())) for i, line in enumerate(lines)]
    headers = [(i, m) for i, m in headers if m is not None]
    capture.require(len(headers) == 1 and headers[0][1][2] == expected, "function_scope")
    index, match = headers[0]
    entry = int(match[1], 16)
    capture.require(entry > 0, "function_address")
    calls = []
    instructions = []
    finished = False
    for line in lines[index + 1:]:
        if not line.strip():
            continue
        if line.startswith("Disassembly of section "):
            finished = True
            continue
        capture.require(not finished, "unexpected_trailing_output")
        match = ROW.fullmatch(line)
        capture.require(match is not None, "instruction_row")
        addr, mnemonic, operand = int(match[1], 16), match[2], match[3] or ""
        capture.require(mnemonic in STRAIGHT, "unsupported_instruction")
        capture.require(len(instructions) < 256 and
                        (addr == entry if not instructions else addr > instructions[-1][0]),
                        "instruction_bound")
        capture.require(not instructions or instructions[-1][1] != "ret", "after_return")
        instructions.append((addr, mnemonic))
        if mnemonic in {"call", "callq"}:
            call = CALL.fullmatch(operand)
            capture.require(call is not None, "indirect_or_unknown_call")
            target = call[2]
            capture.require(target in NAMES or target in EXTERNAL, "unknown_call_target")
            calls.append((int(call[1], 16), target))
    capture.require(instructions and instructions[-1][1] == "ret", "no_terminal_return")
    return {"entry": entry, "calls": calls, "instructions": len(instructions)}


def reachable(functions):
    capture.require(set(functions) == set(NAMES), "function_set")
    entries = [value["entry"] for value in functions.values()]
    capture.require(len(set(entries)) == len(entries), "overlapping_entries")
    extern_addrs = {}
    for value in functions.values():
        for addr, target in value["calls"]:
            if target in functions:
                capture.require(addr == functions[target]["entry"], "local_target_mismatch")
            else:
                capture.require(addr > 0 and addr not in entries, "external_target_mismatch")
                capture.require(extern_addrs.setdefault(target, addr) == addr, "external_target_mismatch")
    capture.require(len(set(extern_addrs.values())) == len(extern_addrs), "external_alias")
    pending = ["main"]
    seen = set()
    effects = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for _, target in functions[name]["calls"]:
            if target in functions:
                pending.append(target)
            else:
                effects.add(EXTERNAL[target])
    all_effects = {EXTERNAL[name] for name in extern_addrs}
    return {"functions": len(functions), "reachable_functions": len(seen),
            "linked_direct_call_classes": sorted(all_effects),
            "reachable_direct_call_classes": sorted(effects)}


def inspect(subject):
    identity = capture.digest(subject)
    imports, raw = capture.inspect(subject)
    names = set()
    for line in raw.decode("ascii").splitlines():
        match = capture.ROW.fullmatch(line.rstrip())
        if match and match[4] == "FUNC" and match[7] == "UND":
            name = capture.NAME.fullmatch(match[8] or "")
            capture.require(name is not None, "unsupported_import")
            names.add(name[1])
    functions = {}
    digests = {}
    for name in NAMES:
        disassembly = capture.run_tool([str(TOOL), "-d", "--no-show-raw-insn",
                                        "--disassemble=" + name, "--", str(subject)])
        functions[name] = parse_function(disassembly, name)
        digests[name] = hashlib.sha256(disassembly).hexdigest()
    for value in functions.values():
        for _, target in value["calls"]:
            if target in EXTERNAL:
                capture.require(target.removesuffix("@plt") in names, "missing_import")
    capture.require(capture.digest(subject) == identity, "artifact_changed")
    result = {"artifact_sha256": identity, "import_output_sha256": imports["analyzer_output_sha256"],
              "function_output_sha256": digests, **reachable(functions)}
    return result, names, functions


def witness(root, image_sha256=None):
    before, baseline_imports, baseline = inspect(root / "baseline")
    after, candidate_imports, candidate = inspect(root / "candidate")
    expected = {"file_open", "file_read", "file_close", "console_output"}
    capture.require(baseline_imports == candidate_imports and
                    set(before["linked_direct_call_classes"]) == expected and
                    set(after["linked_direct_call_classes"]) == expected and
                    before["artifact_sha256"] != after["artifact_sha256"], "matched_control")
    capture.require(set(before["reachable_direct_call_classes"]) == expected - {"console_output"}
                    and set(after["reachable_direct_call_classes"]) == expected
                    and before["reachable_functions"] == 2 and after["reachable_functions"] == 4,
                    "reachability_control")
    synthetic = b"0000000000401000 <main>:\n  401000: call 401010 <read_demo>\n  401005: ret\n"
    altered = {**candidate, "main": {**candidate["main"],
               "calls": [(1, "read_demo")]}}
    negatives = [
        capture.refused(lambda: parse_function(synthetic[:-1], "main")),
        capture.refused(lambda: parse_function(synthetic.replace(b"call 401010 <read_demo>", b"call *%rax"), "main")),
        capture.refused(lambda: parse_function(synthetic.replace(b"call 401010 <read_demo>", b"jmp 401010 <read_demo>"), "main")),
        capture.refused(lambda: parse_function(synthetic.replace(b" <read_demo>", b" <unknown>"), "main")),
        capture.refused(lambda: reachable(altered)),
    ]
    capture.require(all(x["classes"] is None for x in negatives), "negative_control")
    return {
        "schema_version": 1, "scope": "fixed_branchless_named_direct_calls_from_main",
        "source_sha256": capture.digest(root / "subject.c"),
        "collector": {"image_sha256": image_sha256,
                      "objdump_sha256": capture.digest(TOOL.resolve()),
                      "readelf_sha256": capture.digest(capture.TOOL.resolve()),
                      "compiler_sha256": capture.digest(capture.COMPILER.resolve()),
                      "fixture_sha256": capture.digest(Path(__file__)),
                      "helper_sha256": capture.digest(Path(capture.__file__))},
        "baseline": before, "candidate": after, "same_imports": True,
        "reachable_delta": sorted(set(after["reachable_direct_call_classes"]) -
                                  set(before["reachable_direct_call_classes"])),
        "negative_refusals": len(negatives), "artifact_execution": "not_run",
        "runtime_behavior": "untested", "data_transfer": "not_established",
    }


def main():
    root = capture.ROOT
    capture.require(os.uname().machine == "x86_64", "unsupported_architecture")
    capture.require(os.geteuid() != 0, "root_not_allowed")
    capture.require(Path("/proc/net/route").read_text().count("\n") == 1, "route_present")
    capture.require(set(os.listdir("/sys/class/net")) == {"lo"}, "interface_present")
    capture.require(re.search(r"^CapEff:\s+0+$", Path("/proc/self/status").read_text(), re.M) is not None,
                    "capability_present")
    capture.require(os.statvfs(root).f_flag & os.ST_RDONLY, "writable_root")
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    versions = [capture.run_tool([str(tool), "--version"]).splitlines()[0].decode("ascii")
                for tool in [TOOL, capture.TOOL, capture.COMPILER]]
    capture.require(versions[0].startswith("GNU objdump") and versions[1].startswith("GNU readelf")
                    and versions[2].startswith("gcc"), "unexpected_tool")
    print(json.dumps({"tool_versions": versions}), file=sys.stderr)
    print(json.dumps(witness(root, capture.IMAGE.removeprefix("sha256:")), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except capture.Refusal as exc:
        print(json.dumps({"status": "incomplete_or_refused", "reason": str(exc),
                          "reachable_delta": None}))
        raise SystemExit(1)
