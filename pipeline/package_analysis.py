"""Route new bytes from inventoried packages to existing local static analyzers."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import tempfile

import capa_scan
import js_structure
import macho_calls
import source_flow
from package_inventory_stream import StreamInventory, inspect_path, require, Rejected

MAX_COMPONENTS = 4
MAX_STAGED_BYTES = 32 * 1024 * 1024


def leaves(report):
    rows = report["components"]
    containers = {r["physical_id"] for r in rows if r["parent_id"] is None}
    containers.update(rows[r["parent_id"]]["physical_id"] for r in rows if r["parent_id"] is not None)
    containers.update(rows[c["container"]]["physical_id"] for c in report["coverage"])
    return [r for r in rows if r["physical_id"] not in containers]


class CandidateInventory(StreamInventory):
    """Stage new supported spans while the existing decoded spool is alive."""
    def __init__(self, known, directory, capa_enabled, javascript_enabled, macho_enabled=False):
        super().__init__()
        self.known = known
        self.directory = directory
        self.capa_enabled = capa_enabled
        self.javascript_enabled = javascript_enabled
        self.macho_enabled = macho_enabled
        self.staged = {}
        self.routes = {}
        self.bytes = 0

    def record(self, parent, name, offset, span, physical=None):
        identity = super().record(parent, name, offset, span, physical)
        row = self.rows[identity]
        digest = row["sha256"]
        if parent is None or digest in self.known or digest in self.routes:
            return identity
        if ((span.size >= 4 and span.read(0, 4) == b"\x7fELF") or
            (span.size >= 2 and span.read(0, 2) == b"MZ")):
            route, bound = "capa", capa_scan.MAX_ARTIFACT
        elif span.size >= 4 and span.read(0, 4) == macho_calls.MAGIC:
            route, bound = "macho_import_branches", macho_calls.MAX_ARTIFACT
        elif name.lower().endswith(".py"):
            route, bound = "python_source_flow", source_flow.MAX_BYTES
        elif name.lower().endswith((".js", ".mjs", ".cjs")):
            route, bound = "javascript_structure", js_structure.MAX_BYTES
        else:
            return identity
        self.routes[digest] = route
        if ((route == "capa" and not self.capa_enabled) or
            (route == "javascript_structure" and not self.javascript_enabled) or
            (route == "macho_import_branches" and not self.macho_enabled)):
            return identity
        if (span.size > bound or len(self.staged) >= MAX_COMPONENTS or
            self.bytes + span.size > MAX_STAGED_BYTES):
            return identity
        dest = self.directory / f"component-{len(self.staged)}"
        hasher = hashlib.sha256()
        with dest.open("xb") as target:
            for chunk in span.chunks():
                require(target.write(chunk) == len(chunk), "component staging write failed")
                hasher.update(chunk)
        require(hasher.hexdigest() == digest, "component staging hash mismatch")
        dest.chmod(0o400)
        self.staged[digest] = dest
        self.bytes += span.size
        return identity


def analyze(kind, baseline, candidate, capa_path=None, capa_sha256=None,
            astgrep_path=None, astgrep_sha256=None,
            objdump_path=None, objdump_sha256=None):
    before = inspect_path(baseline, kind)
    known = {r["sha256"] for r in leaves(before)}
    with tempfile.TemporaryDirectory(prefix="spycanary-components-") as directory:
        root = Path(directory).resolve()
        inventory = CandidateInventory(known, root, capa_path is not None, astgrep_path is not None,
                                       objdump_path is not None)
        after = inspect_path(candidate, kind, inventory)
        # The archive and spool have passed complete structural traversal and
        # input fingerprint validation before any analyzer is launched.
        changed = {}
        unchanged = set()
        for row in leaves(after):
            digest = row["sha256"]
            if digest in known:
                unchanged.add(digest)
            else:
                changed.setdefault(digest, []).append(row["id"])

        results = []
        tool = tool_digest = None
        tool_error = None
        js_tool = js_digest = js_error = None
        macho_tool = macho_digest = macho_error = None
        for digest, ids in sorted(changed.items()):
            route = inventory.routes.get(digest)
            path = inventory.staged.get(digest)
            item = {"component_sha256": digest, "component_ids": ids,
                    "route": route, "status": "unrouted", "evidence": None}
            if route is not None:
                if ((route == "capa" and capa_path is None) or
                    (route == "javascript_structure" and astgrep_path is None) or
                    (route == "macho_import_branches" and objdump_path is None)):
                    item["status"] = "tool_not_configured"
                elif path is None:
                    item["status"] = "budget_or_size_limit"
                elif route == "python_source_flow":
                    raw = source_flow.read_regular(path)
                    require(hashlib.sha256(raw).hexdigest() == digest, "staged source changed")
                    evidence = source_flow.inspect_source(raw)
                    item.update(status=evidence["status"], evidence=evidence)
                elif route == "javascript_structure":
                    if js_tool is None and js_error is None:
                        try:
                            js_tool, js_digest = js_structure.prepare_tool(astgrep_path, astgrep_sha256, root)
                        except (OSError, capa_scan.Incomplete):
                            js_error = "tool_unavailable_or_unverified"
                    if js_error:
                        item["status"] = js_error
                    else:
                        evidence = js_structure.scan(path, js_tool, root, js_digest)
                        require(evidence["artifact_sha256"] in (digest, None), "staged JavaScript changed")
                        item.update(status=evidence["status"], evidence=evidence)
                elif route == "macho_import_branches":
                    if macho_tool is None and macho_error is None:
                        try:
                            macho_tool, macho_digest = macho_calls.prepare_tool(objdump_path, objdump_sha256, root)
                        except (OSError, capa_scan.Incomplete):
                            macho_error = "tool_unavailable_or_unverified"
                    if macho_error:
                        item["status"] = macho_error
                    else:
                        evidence = macho_calls.scan(path, macho_tool, root, macho_digest)
                        require(evidence["artifact_sha256"] in (digest, None), "staged Mach-O changed")
                        item.update(status=evidence["status"], evidence=evidence)
                else:
                    if tool is None and tool_error is None:
                        try:
                            tool, tool_digest = capa_scan.prepare_tool(capa_path, capa_sha256, root, capa_scan.TIMEOUT)
                        except (OSError, capa_scan.Incomplete):
                            tool_error = "tool_unavailable_or_unverified"
                    if tool_error:
                        item["status"] = tool_error
                    else:
                        evidence = capa_scan.scan(path, tool, root, capa_scan.TIMEOUT, tool_digest)
                        require(evidence["artifact_sha256"] in (digest, None), "staged binary changed")
                        item.update(status=evidence["coverage"], evidence=evidence)
            results.append(item)
        return {
            "schema_version": 1, "profile": "changed_leaf_static_v1",
            "baseline": before, "candidate": after, "unchanged_leaf_digests": len(unchanged),
            "baseline_only_leaf_digests": len(known - unchanged),
            "changed_leaf_analysis": results, "staged_bytes": inventory.bytes,
            "changed_leaf_status_counts": dict(sorted(Counter(item["status"] for item in results).items())),
            "source_analyzer_sha256": hashlib.sha256(Path(source_flow.__file__).read_bytes()).hexdigest(),
            "analysis_limits": {"staged_components": MAX_COMPONENTS, "staged_bytes": MAX_STAGED_BYTES},
            "whole_artifact_coverage": "not_established",
            "runtime_behavior": "untested", "data_transfer": "not_established",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("deb", "tar", "asar"))
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--capa", type=Path)
    parser.add_argument("--capa-sha256")
    parser.add_argument("--ast-grep", type=Path)
    parser.add_argument("--ast-grep-sha256")
    parser.add_argument("--llvm-objdump", type=Path)
    parser.add_argument("--llvm-objdump-sha256")
    args = parser.parse_args()
    for path, pin in ((args.capa, args.capa_sha256), (args.ast_grep, args.ast_grep_sha256),
                      (args.llvm_objdump, args.llvm_objdump_sha256)):
        if (path is None) != (pin is None) or (pin is not None and not re.fullmatch("[0-9a-f]{64}", pin)):
            parser.error("tool path and expected SHA-256 must be supplied together")
    try:
        report = analyze(args.kind, args.baseline, args.candidate, args.capa, args.capa_sha256,
                         args.ast_grep, args.ast_grep_sha256, args.llvm_objdump, args.llvm_objdump_sha256)
    except (Rejected, OSError, ValueError, RecursionError):
        print('{"schema_version":1,"status":"inventory_or_analysis_refused","whole_artifact_coverage":"not_established"}')
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
