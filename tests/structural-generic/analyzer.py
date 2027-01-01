#!/usr/bin/env python3
"""Bounded direct-call evidence for a declared, symbolized x86-64 ELF section.

This test-only analyzer never executes a subject. Refusal is not absence.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct

spec = importlib.util.spec_from_file_location("capture", Path(__file__).with_name("capture.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

require = capture.require
TOOL = Path("/usr/bin/objdump")
SECTION = "spycanary_text"
ROOT_SYMBOL = "main"
MAX_FUNCTIONS = 64
MAX_INSTRUCTIONS = 4096
MAX_SECTION = 65536
SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
LABEL = re.compile(r"([0-9a-f]{1,16}) <([A-Za-z_][A-Za-z0-9_@]{0,67})>:")
ROW = re.compile(r"\s*([0-9a-f]{1,16}):\s+((?:[0-9a-f]{2}\s+)+)\s*([a-z][a-z0-9]{0,15})(?:\s+(.*?))?\s*")
CALL = re.compile(r"([0-9a-f]{1,16}) <([A-Za-z_][A-Za-z0-9_@]{0,67})>")
STRAIGHT = {"push", "pop", "mov", "movb", "movl", "movq", "movabs", "lea", "sub",
            "add", "xor", "nop", "endbr64", "leave", "ret", "call", "callq"}
CAPABILITIES = {
    "open": "file_open", "read": "file_read", "close": "file_close",
    "puts": "console_output", "putchar": "console_output",
    "socket": "socket_create", "connect": "socket_connect",
}
SCOPE = "declared_fixture_section_branchless_direct_calls"
LIMITS = {"functions": MAX_FUNCTIONS, "instructions": MAX_INSTRUCTIONS,
          "section_bytes": MAX_SECTION, "artifact_bytes": capture.MAX_BINARY,
          "tool_output_bytes": capture.LIMIT}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def span(data, offset, size):
    require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset, "elf_span")
    return data[offset:offset + size]


def name_at(table, offset):
    require(0 <= offset < len(table), "string_offset")
    end = table.find(b"\0", offset, min(len(table), offset + 256))
    require(end >= offset, "string_bound")
    try:
        return table[offset:end].decode("ascii", errors="strict")
    except UnicodeError as error:
        raise capture.Refusal("string_encoding") from error


def elf(data):
    require(64 <= len(data) <= capture.MAX_BINARY, "elf_size")
    require(data[:7] == b"\x7fELF\x02\x01\x01", "elf_kind")
    e = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    require(e[0:3] == (2, 62, 1) and e[7] == 64 and e[10] == 64, "elf_architecture")
    section_offset, count, names_index = e[5], e[11], e[12]
    require(1 < count <= 128 and 0 < names_index < count, "section_count")
    table = span(data, section_offset, count * 64)
    sections = list(struct.iter_unpack("<IIQQQQIIQQ", table))
    names = sections[names_index]
    require(names[1] == 3, "section_names")
    names_bytes = span(data, names[4], names[5])
    by_name = {}
    for i, section in enumerate(sections):
        name = name_at(names_bytes, section[0])
        require(name not in by_name, "duplicate_section")
        by_name[name] = i
        if section[1] != 8:
            span(data, section[4], section[5])
    require(all(n in by_name for n in (SECTION, ".symtab", ".dynsym", ".plt")), "required_sections")
    code_index = by_name[SECTION]
    code = sections[code_index]
    require(code[1] == 1 and code[2] == 6 and 0 < code[3] < 2**63
            and 0 < code[5] <= MAX_SECTION, "section_scope")
    plt = sections[by_name[".plt"]]
    require(plt[1] == 1 and plt[2] == 6 and 0 < plt[3] < 2**63
            and 0 < plt[5] <= MAX_SECTION, "plt_scope")
    require(code[3] + code[5] <= plt[3] or plt[3] + plt[5] <= code[3], "section_alias")

    def symbols(section_name, section_type):
        sec = sections[by_name[section_name]]
        require(sec[1] == section_type and sec[9] == 24 and
                0 < sec[5] <= capture.MAX_SYMBOLS * 24 and sec[5] % 24 == 0, "symbol_table")
        require(0 < sec[6] < len(sections) and sections[sec[6]][1] == 3, "symbol_strings")
        strings = sections[sec[6]]
        raw = span(data, strings[4], strings[5])
        for offset, info, other, index, addr, size in struct.iter_unpack(
                "<IBBHQQ", span(data, sec[4], sec[5])):
            yield name_at(raw, offset), info & 15, index, addr, size

    functions = {}
    for name, kind, index, addr, size in symbols(".symtab", 2):
        if index != code_index:
            continue
        if kind == 3 and not name:
            continue
        require(kind == 2 and SYMBOL.fullmatch(name) is not None and name not in functions
                and 0 < size <= MAX_SECTION, "ambiguous_function")
        functions[name] = (addr, size)
    require(ROOT_SYMBOL in functions and 0 < len(functions) <= MAX_FUNCTIONS, "function_coverage")
    cursor = code[3]
    for addr, size in sorted(functions.values()):
        require(addr == cursor and size <= code[3] + code[5] - addr, "uncovered_or_overlapping_code")
        cursor += size
    require(cursor == code[3] + code[5], "uncovered_or_overlapping_code")
    imports = set()
    for name, kind, index, _, _ in symbols(".dynsym", 11):
        if kind == 2 and index == 0:
            require(SYMBOL.fullmatch(name) is not None and name not in imports, "ambiguous_import")
            imports.add(name)
    return functions, imports, code, plt


def lines(raw):
    require(0 < len(raw) <= capture.LIMIT and raw.endswith(b"\n"), "disassembly_bound")
    try:
        return raw.decode("ascii", errors="strict").splitlines()
    except UnicodeError as exc:
        raise capture.Refusal("disassembly_encoding") from exc


def parse_code(raw, data, code, functions):
    header = "Disassembly of section " + SECTION + ":"
    rows = lines(raw)
    require(rows.count(header) == 1, "disassembly_scope")
    results = {}
    current = None
    count = 0
    cursor = code[3]
    for line in rows[rows.index(header) + 1:]:
        if not line.strip():
            continue
        label = LABEL.fullmatch(line.strip())
        if label:
            if current is not None:
                require(results[current]["returned"] and cursor == sum(functions[current]), "function_boundary")
            current = label[2]
            require(current in functions and current not in results and
                    int(label[1], 16) == cursor == functions[current][0], "symbol_boundary")
            results[current] = {"calls": [], "returned": False, "instructions": 0}
            continue
        require(current in results and not results[current]["returned"], "instruction_boundary")
        match = ROW.fullmatch(line)
        require(match is not None, "instruction_row")
        addr, encoded, op, operand = int(match[1], 16), bytes.fromhex(match[2]), match[3], match[4] or ""
        require(addr == cursor and 0 < len(encoded) <= 15
                and cursor + len(encoded) <= sum(functions[current]), "instruction_span")
        require(encoded == span(data, code[4] + addr - code[3], len(encoded)), "instruction_bytes")
        require(op in STRAIGHT and count < MAX_INSTRUCTIONS, "unsupported_instruction")
        cursor += len(encoded)
        count += 1
        results[current]["instructions"] += 1
        if op in {"call", "callq"}:
            call = CALL.fullmatch(operand)
            require(call is not None and len(encoded) == 5 and encoded[0] == 0xe8, "indirect_or_unknown_call")
            target = int(call[1], 16)
            require(cursor + int.from_bytes(encoded[1:], "little", signed=True) == target, "call_target_bytes")
            results[current]["calls"].append((target, call[2]))
        if op == "ret":
            require(encoded == b"\xc3" and not operand, "unsupported_return")
            results[current]["returned"] = True
    require(current is not None and results[current]["returned"] and cursor == code[3] + code[5]
            and set(results) == set(functions), "incomplete_disassembly")
    return results, count


def plt_entries(raw, plt):
    header = "Disassembly of section .plt:"
    rows = lines(raw)
    require(rows.count(header) == 1, "plt_disassembly_scope")
    entries = {}
    addresses = set()
    for line in rows[rows.index(header) + 1:]:
        label = LABEL.fullmatch(line.strip())
        if label is None:
            continue
        addr, name = int(label[1], 16), label[2]
        require(plt[3] <= addr < plt[3] + plt[5] and name not in entries
                and addr not in addresses, "ambiguous_plt")
        entries[name] = addr
        addresses.add(addr)
    return entries


def reach(functions, graph, imports, externals):
    effects = {}
    for name, record in graph.items():
        effects[name] = set()
        for addr, target in record["calls"]:
            if target in functions:
                require(addr == functions[target][0], "internal_target_mismatch")
            else:
                require(target.endswith("@plt") and externals.get(target) == addr, "external_target_mismatch")
                external = target.removesuffix("@plt")
                require(external in imports and external in CAPABILITIES, "unsupported_external")
                effects[name].add(CAPABILITIES[external])
    pending, seen = [ROOT_SYMBOL], set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        pending.extend(target for _, target in graph[name]["calls"] if target in functions)
    # Cycles are outside this branchless-return coverage model, even if unreachable.
    active, done = set(), set()
    def visit(name):
        require(name not in active, "recursive_path")
        if name in done:
            return
        active.add(name)
        for _, target in graph[name]["calls"]:
            if target in functions:
                visit(target)
        active.remove(name)
        done.add(name)
    for name in functions:
        visit(name)
    return {"functions": len(functions), "reachable_functions": len(seen),
            "linked_classes": sorted(set().union(*effects.values())),
            "reachable_classes": sorted(set().union(*(effects[name] for name in seen)))}


def inspect(path):
    identity = capture.digest(path)
    with path.open("rb") as stream:
        data = stream.read(capture.MAX_BINARY + 1)
    require(digest(data) == identity, "artifact_changed")
    functions, imports, code, plt = elf(data)
    raw = capture.run_tool([str(TOOL), "-d", "--insn-width=15", "-j", SECTION, "--", str(path)])
    external_raw = capture.run_tool([str(TOOL), "-d", "-j", ".plt", "--", str(path)])
    graph, count = parse_code(raw, data, code, functions)
    result = reach(functions, graph, imports, plt_entries(external_raw, plt))
    require(capture.digest(path) == identity, "artifact_changed")
    return {"artifact_sha256": identity, "coverage": {"status": "complete", "scope": SCOPE,
            "section_bytes": code[5], "instructions": count}, "code_output_sha256": digest(raw),
            "plt_output_sha256": digest(external_raw), **result}


def compare(before_path, after_path):
    try:
        before, after = inspect(before_path), inspect(after_path)
        require(before["artifact_sha256"] != after["artifact_sha256"], "same_artifact")
    except capture.Refusal as error:
        return {"status": "incomplete_or_refused", "reason": str(error),
                "reachable_delta": None, "scope": SCOPE, "artifact_execution": "not_run",
                "data_transfer": "not_established"}
    a, b = set(before["reachable_classes"]), set(after["reachable_classes"])
    return {"status": "complete", "scope": SCOPE, "baseline": before, "candidate": after,
            "reachable_delta": {"added": sorted(b - a), "removed": sorted(a - b)},
            "artifact_execution": "not_run", "data_transfer": "not_established"}
