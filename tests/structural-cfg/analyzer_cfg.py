#!/usr/bin/env python3
"""Version 2: conservative bounded direct CFG evidence for synthetic ELF."""
import importlib.util
from pathlib import Path
import re

spec = importlib.util.spec_from_file_location("baseline", Path(__file__).with_name("analyzer.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
capture = base.capture
require = capture.require
SCOPE = "declared_fixture_section_direct_cfg_possible_reach"
VERSION = 2
# The displacement and condition-code nibble must match the disassembler row.
CONDITIONS = {
    "jo": 0, "jno": 1, "jb": 2, "jc": 2, "jnae": 2,
    "jae": 3, "jnb": 3, "jnc": 3, "je": 4, "jz": 4,
    "jne": 5, "jnz": 5, "jbe": 6, "jna": 6, "ja": 7, "jnbe": 7,
    "js": 8, "jns": 9, "jp": 10, "jpe": 10, "jnp": 11, "jpo": 11,
    "jl": 12, "jnge": 12, "jge": 13, "jnl": 13,
    "jle": 14, "jng": 14, "jg": 15, "jnle": 15,
}
STRAIGHT = (base.STRAIGHT - {"ret", "call", "callq"}) | {
    "cmp", "cmpb", "cmpw", "cmpl", "cmpq", "test", "testb", "testw", "testl", "testq",
    "and", "or", "inc", "dec", "movzbl", "movzwl", "movsbl", "movslq",
}
TARGET = re.compile(r"([0-9a-f]{1,16}) <([A-Za-z_][A-Za-z0-9_]{0,63})(?:\+0x([0-9a-f]{1,16}))?>")
MAX_EDGES = base.MAX_INSTRUCTIONS * 2
LIMITS = {**base.LIMITS, "cfg_edges": MAX_EDGES}


def branch(op, operand, encoded, cursor, name, function):
    m = TARGET.fullmatch(operand)
    require(m is not None, "indirect_or_unknown_branch")
    target = int(m[1], 16)
    entry, size = function
    require(m[2] == name and target == entry + int(m[3] or "0", 16)
            and entry <= target < entry + size, "out_of_scope_branch")
    if op in {"jmp", "jmpq"}:
        if len(encoded) == 2 and encoded[0] == 0xeb:
            offset = encoded[1:]
        elif len(encoded) == 5 and encoded[0] == 0xe9:
            offset = encoded[1:]
        else:
            raise capture.Refusal("unsupported_branch_encoding")
    else:
        condition = CONDITIONS[op]
        if len(encoded) == 2 and encoded[0] == 0x70 + condition:
            offset = encoded[1:]
        elif len(encoded) == 6 and encoded[:2] == bytes((0x0f, 0x80 + condition)):
            offset = encoded[2:]
        else:
            raise capture.Refusal("branch_condition_mismatch")
    require(cursor + int.from_bytes(offset, "little", signed=True) == target, "branch_target_bytes")
    return target


def parse_code(raw, data, code, functions):
    header = "Disassembly of section " + base.SECTION + ":"
    rows = base.lines(raw)
    require(rows.count(header) == 1, "disassembly_scope")
    graph = {}
    count = edge_count = 0
    current = None
    cursor = code[3]
    for line in rows[rows.index(header) + 1:]:
        if not line.strip():
            continue
        label = base.LABEL.fullmatch(line.strip())
        if label:
            if current is not None:
                require(cursor == sum(functions[current]), "function_boundary")
            current = label[2]
            require(current in functions and current not in graph and
                    int(label[1], 16) == cursor == functions[current][0], "symbol_boundary")
            graph[current] = {}
            continue
        require(current in graph, "instruction_boundary")
        m = base.ROW.fullmatch(line)
        require(m is not None, "instruction_row")
        addr, encoded, op, operand = int(m[1], 16), bytes.fromhex(m[2]), m[3], m[4] or ""
        require(addr == cursor and 0 < len(encoded) <= 15
                and cursor + len(encoded) <= sum(functions[current]), "instruction_span")
        require(encoded == base.span(data, code[4] + addr - code[3], len(encoded)), "instruction_bytes")
        require(count < base.MAX_INSTRUCTIONS, "instruction_bound")
        cursor += len(encoded)
        count += 1
        call = None
        if op in {"call", "callq"}:
            match = base.CALL.fullmatch(operand)
            require(match is not None and len(encoded) == 5 and encoded[0] == 0xe8, "indirect_or_unknown_call")
            target = int(match[1], 16)
            require(cursor + int.from_bytes(encoded[1:], "little", signed=True) == target, "call_target_bytes")
            call = (target, match[2])
            successors = (cursor,)
        elif op == "ret":
            require(encoded == b"\xc3" and not operand, "unsupported_return")
            successors = ()
        elif op in CONDITIONS or op in {"jmp", "jmpq"}:
            target = branch(op, operand, encoded, cursor, current, functions[current])
            successors = (target, cursor) if op in CONDITIONS else (target,)
        else:
            require(op in STRAIGHT, "unsupported_instruction")
            successors = (cursor,)
        require(addr not in graph[current], "instruction_alias")
        edge_count += len(successors)
        require(edge_count <= MAX_EDGES, "edge_bound")
        graph[current][addr] = (successors, call)
    require(current is not None and cursor == code[3] + code[5]
            and set(graph) == set(functions), "incomplete_disassembly")
    for name, instructions in graph.items():
        require(functions[name][0] in instructions, "missing_entry")
        for successors, _ in instructions.values():
            require(all(target in instructions for target in successors), "invalid_instruction_boundary")
    return graph, count, edge_count


def reach(functions, graph, imports, externals):
    linked = set()
    effects = {}
    calls = {}
    for name, instructions in graph.items():
        for addr, (_, call) in instructions.items():
            if call is None:
                continue
            target, symbol = call
            if symbol in functions:
                require(target == functions[symbol][0], "internal_target_mismatch")
                calls[name, addr] = symbol
            else:
                require(symbol.endswith("@plt") and externals.get(symbol) == target, "external_target_mismatch")
                external = symbol.removesuffix("@plt")
                require(external in imports and external in base.CAPABILITIES, "unsupported_external")
                effects[name, addr] = base.CAPABILITIES[external]
                linked.add(base.CAPABILITIES[external])

    pending = [(base.ROOT_SYMBOL, functions[base.ROOT_SYMBOL][0])]
    seen = set()
    possible = set()
    while pending:
        name, addr = pending.pop()
        if (name, addr) in seen:
            continue
        seen.add((name, addr))
        require(len(seen) <= base.MAX_INSTRUCTIONS, "traversal_bound")
        successors, _ = graph[name][addr]
        pending.extend((name, target) for target in successors)
        if (name, addr) in calls:
            target_name = calls[name, addr]
            # Fallthrough remains possible, not a claim this call returns.
            pending.append((target_name, functions[target_name][0]))
        if (name, addr) in effects:
            possible.add(effects[name, addr])
    return {"functions": len(functions), "possible_functions": len({name for name, _ in seen}),
            "possible_instructions": len(seen), "linked_classes": sorted(linked),
            "possible_classes": sorted(possible)}


def inspect(path):
    identity = capture.digest(path)
    with path.open("rb") as stream:
        data = stream.read(capture.MAX_BINARY + 1)
    require(base.digest(data) == identity, "artifact_changed")
    functions, imports, code, plt = base.elf(data)
    raw = capture.run_tool([str(base.TOOL), "-d", "--insn-width=15", "-j", base.SECTION, "--", str(path)])
    external_raw = capture.run_tool([str(base.TOOL), "-d", "-j", ".plt", "--", str(path)])
    graph, count, edges = parse_code(raw, data, code, functions)
    result = reach(functions, graph, imports, base.plt_entries(external_raw, plt))
    require(capture.digest(path) == identity, "artifact_changed")
    return {"artifact_sha256": identity, "coverage": {"status": "complete", "scope": SCOPE,
            "section_bytes": code[5], "instructions": count, "cfg_edges": edges},
            "code_output_sha256": base.digest(raw), "plt_output_sha256": base.digest(external_raw), **result}


def compare(before_path, after_path):
    common = {"schema_version": VERSION, "scope": SCOPE, "artifact_execution": "not_run",
              "path_feasibility": "not_established", "data_transfer": "not_established"}
    try:
        before, after = inspect(before_path), inspect(after_path)
        require(before["artifact_sha256"] != after["artifact_sha256"], "same_artifact")
    except capture.Refusal as error:
        return {**common, "status": "incomplete_or_refused", "reason": str(error), "possible_delta": None}
    a, b = set(before["possible_classes"]), set(after["possible_classes"])
    return {**common, "status": "complete", "baseline": before, "candidate": after,
            "possible_delta": {"added": sorted(b - a), "removed": sorted(a - b)}}
