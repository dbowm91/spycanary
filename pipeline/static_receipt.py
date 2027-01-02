"""Compact receipts from already retained normalized static reports; no analyzer runs."""
from collections import Counter
import hashlib
import re

from behavior_compare import digest, require
from behavior_fixture import fields, integer, sha256
import capa_scan
import js_structure
import macho_calls
import package_analysis
import source_flow

MAX_REPORT = 4 * 1024 * 1024
ORIGIN = "retained_normalized_static_report"
CAPA_SCOPES = {f"capa_vivisect_{fmt}" for fmt in capa_scan.PROFILES} | {"capa_vivisect_format_unreported"}
CAPA_COUNTS = {"capability_rules", "capability_match_locations", "file_read_match_locations",
               "file_write_match_locations", "network_match_locations"}
MACHO_COUNTS = {"observed_imports", "direct_named_call_sites"}
JS_COUNTS = set(js_structure.PATTERNS)
PYTHON_COUNTS = {"python_syntactic_leads"}
PACKAGE_COUNTS = {"changed_leaf_digests", "analyzed_changed_leaf_digests", "unknown_changed_leaf_digests",
                  "changed_leaf_additional_references"}
SCOPES = {scope: CAPA_COUNTS for scope in CAPA_SCOPES} | {
    "macho_import_branches": MACHO_COUNTS, "javascript_structure": JS_COUNTS,
    "package_changed_leaf_analysis": PACKAGE_COUNTS | CAPA_COUNTS | MACHO_COUNTS | JS_COUNTS | PYTHON_COUNTS,
}
ROUTE_COUNTS = {"capa": CAPA_COUNTS, "macho_import_branches": MACHO_COUNTS,
                "javascript_structure": JS_COUNTS, "python_source_flow": PYTHON_COUNTS}
ROUTES = set(ROUTE_COUNTS)


def bounded_list(value, maximum):
    require(type(value) is list and len(value) <= maximum, "static list bound")
    return value


def scoped_counts(route, report, artifact):
    """Return completed observation only; unsupported/incomplete is not zero."""
    require(report["runtime_behavior"] == "untested", "static behavior claim")
    require(report["data_transfer"] == ("unestablished" if route == "python_source_flow" else "not_established"),
            "static transfer claim")
    if route == "capa":
        require(report["artifact_sha256"] == artifact, "component identity")
        if report["coverage"] != "analyzer_completed":
            return None
        fmt = report.get("native_format", "format_unreported")
        require((fmt in capa_scan.PROFILES or "native_format" not in report) and not report["limitations"] and report["reason"] is None,
                "unsupported capa scope")
        found = bounded_list(report["findings"], 4096)
        counts = Counter(dict.fromkeys(CAPA_COUNTS, 0))
        seen = set()
        for row in found:
            fields(row, {"rule", "namespace", "matches"})
            name, ns = row["rule"], row["namespace"]
            require(type(name) is type(ns) is str and 0 < len(name) <= 256 and len(ns) <= 256
                    and name.isprintable() and (not ns or ns.isprintable()) and (ns, name) not in seen,
                    "invalid capa observation")
            seen.add((ns, name))
            n = integer(row["matches"], 1)
            counts["capability_rules"] += 1
            counts["capability_match_locations"] += n
            for prefix, key in (("host-interaction/file-system/read", "file_read_match_locations"),
                                ("host-interaction/file-system/write", "file_write_match_locations"),
                                ("communication", "network_match_locations")):
                if ns == prefix or ns.startswith(prefix + "/"):
                    counts[key] += n
        return f"capa_vivisect_{fmt}", digest([capa_scan.VERSION, "vivisect", fmt]), dict(counts)
    if route in {"macho_import_branches", "javascript_structure"}:
        require(report["artifact_sha256"] == artifact and report["data_flow"] == report["whole_artifact_coverage"] == "not_established",
                "static adapter identity or scope")
        if route == "macho_import_branches":
            if report["status"] != "import_branch_scan_completed":
                return None
            require(report["scope"] == "thin_arm64_executable_imports_and_annotated_text_branches"
                    and report["version"] == macho_calls.VERSION, "Mach-O scope")
            found = bounded_list(report["findings"], macho_calls.MAX_IMPORTS)
            seen, total = set(), 0
            for row in found:
                fields(row, {"symbol", "direct_stub_branches"})
                symbol = row["symbol"]
                require(type(symbol) is str and re.fullmatch(macho_calls.SYMBOL, symbol)
                        and symbol not in seen, "invalid import")
                seen.add(symbol)
                total += integer(row["direct_stub_branches"])
            require(total <= macho_calls.MAX_BRANCHES, "branch bound")
            return route, digest([report["version"], report["scope"]]), {
                "observed_imports": len(seen), "direct_named_call_sites": total}
        if report["status"] != "structural_pattern_scan_completed":
            return None
        require(report["scope"] == "direct_js_syntactic_patterns_only" and report["version"] == js_structure.VERSION,
                "JavaScript scope")
        rules_digest = digest([js_structure.rule(name, expression) for name, expression in js_structure.PATTERNS.items()])
        require(sha256(report["rules_sha256"]) == rules_digest, "JavaScript rule scope")
        counts = Counter(dict.fromkeys(JS_COUNTS, 0))
        seen = set()
        for row in bounded_list(report["findings"], js_structure.MAX_MATCHES):
            fields(row, {"class", "body_property", "fetch_context"})
            require(row["class"] in JS_COUNTS, "unexpected JavaScript class")
            body, context = span(row["body_property"], js_structure.MAX_BYTES), span(row["fetch_context"], js_structure.MAX_BYTES)
            key = (row["class"], body, context)
            require(context[0] <= body[0] < body[1] <= context[1] and key not in seen, "invalid JavaScript span")
            seen.add(key)
            counts[row["class"]] += 1
        return route, digest([report["version"], report["scope"], rules_digest]), dict(counts)
    require(route == "python_source_flow" and report["sha256"] == artifact, "Python identity")
    if report["status"] != "supported_subset":
        return None
    require(integer(report["schema_version"]) == 1, "Python version")
    leads = bounded_list(report["leads"], source_flow.MAX_FINDINGS)
    for lead in leads:
        fields(lead, {"category", "sink_category", "relationship", "source", "sink", "argument"})
        require(lead["category"] in source_flow.SOURCES.values() and lead["sink_category"] in source_flow.SINKS.values()
                and lead["relationship"] == "syntactic_direct_definition_use", "Python lead scope")
        for key in ("source", "sink", "argument"):
            span(lead[key], source_flow.MAX_BYTES)
    return route, None, {"python_syntactic_leads": len(leads)}


def span(value, limit):
    fields(value, {"offset", "length"})
    start, end = integer(value["offset"]), integer(value["offset"]) + integer(value["length"], 1)
    require(end <= limit, "span bound")
    return start, end


def package_leaves(inventory):
    require(inventory["schema"] == 1 and inventory["profile"] == "stream-xz-v1", "inventory scope")
    rows = bounded_list(inventory["components"], 8192)
    require(rows and rows[0]["parent_id"] is None, "inventory root")
    for n, row in enumerate(rows):
        require(row["id"] == n and integer(row["physical_id"]) <= n and
                row["sha256"] == rows[row["physical_id"]]["sha256"], "component identity")
        sha256(row["sha256"])
        require(n == 0 or integer(row["parent_id"]) < n, "component parent")
    for row in bounded_list(inventory["coverage"], 8192):
        require(row["complete"] is True and integer(row["container"]) < len(rows), "inventory coverage")
    leaves = {}
    for row in package_analysis.leaves(inventory):
        leaves.setdefault(row["sha256"], []).append(row["id"])
    return sha256(rows[0]["sha256"]), leaves


def receipt(artifact, scenario, source, scope, profile, collectors, coverage, counts, baseline=None):
    result = {"artifact_sha256": artifact, "scenario_sha256": scenario, "report": {
        "source_kind": ORIGIN, "source_sha256": source, "scope": scope,
        "profile_sha256": profile, "collectors": collectors, "coverage": coverage,
        "comparison_baseline_sha256": baseline,
        "observation_counts": counts}}
    observation(result["report"])
    return result


def produce(report, raw, expected, scenario, role=None):
    source = hashlib.sha256(raw).hexdigest()
    require(source == sha256(expected), "source report digest mismatch")
    sha256(scenario)
    if report.get("profile") == "changed_leaf_static_v1":
        require(role is None and integer(report["schema_version"]) == 1 and
                report["whole_artifact_coverage"] == report["data_transfer"] == "not_established" and
                report["runtime_behavior"] == "untested", "package scope")
        before, old = package_leaves(report["baseline"])
        after, new = package_leaves(report["candidate"])
        require(before != after, "distinct artifacts")
        changed = {key: ids for key, ids in new.items() if key not in old}
        counts = Counter(dict.fromkeys(PACKAGE_COUNTS, 0))
        counts["changed_leaf_digests"] = len(changed)
        counts["changed_leaf_additional_references"] = sum(len(ids) - 1 for ids in changed.values())
        collectors = {}
        for item in bounded_list(report["changed_leaf_analysis"], 8192):
            artifact, route, evidence = item["component_sha256"], item["route"], item["evidence"]
            require(changed.pop(artifact) == item["component_ids"] and (route is None or route in ROUTES), "changed leaf mismatch")
            if evidence is None:
                counts["unknown_changed_leaf_digests"] += 1
                continue
            result = scoped_counts(route, evidence, artifact)
            if result is None:
                counts["unknown_changed_leaf_digests"] += 1
                continue
            _, _, observed = result
            expected_status = evidence["coverage"] if route == "capa" else evidence["status"]
            require(item["status"] == expected_status, "leaf report status mismatch")
            tool = sha256(report["source_analyzer_sha256"] if route == "python_source_flow" else evidence["tool_sha256"])
            require(collectors.setdefault(route, tool) == tool, "mixed collector")
            counts.update(observed)
            counts["analyzed_changed_leaf_digests"] += 1
        require(not changed, "missing changed leaf")
        # The package tool analyzed only new bytes. Do not infer any baseline
        # analyzer observations from the presence of a baseline inventory.
        return {"candidate": receipt(after, scenario, source, "package_changed_leaf_analysis", None, collectors,
                                     "candidate_only", dict(counts), before)}
    if "baseline" in report and "candidate" in report:
        require(role is None and integer(report["schema_version"]) == 1, "paired static input")
        if report.get("analyzer") == "capa":
            require(report["version"] == capa_scan.VERSION and report["backend"] == "vivisect", "capa profile")
            route = "capa"
        else:
            route = "macho_import_branches"
        pair = {key: report[key] for key in ("baseline", "candidate")}
    else:
        require(role in {"baseline", "candidate"}, "single adapter needs role")
        route = "javascript_structure"
        pair = {role: report}
    receipts = {}
    for key, evidence in pair.items():
        if evidence is None or evidence.get("artifact_sha256") is None:
            continue
        artifact = sha256(evidence["artifact_sha256"])
        result = scoped_counts(route, evidence, artifact)
        if result is not None:
            scope, profile, counts = result
            coverage = "profile_unreported" if scope == "capa_vivisect_format_unreported" else "scoped"
            receipts[key] = receipt(artifact, scenario, source, scope, profile,
                                    {route: sha256(evidence["tool_sha256"])}, coverage, counts)
    require(receipts, "no completed static observation")
    if len(receipts) == 2:
        require(receipts["baseline"]["artifact_sha256"] != receipts["candidate"]["artifact_sha256"], "distinct artifacts")
    return receipts


def observation(report):
    fields(report, {"source_kind", "source_sha256", "scope", "profile_sha256", "collectors", "coverage", "observation_counts", "comparison_baseline_sha256"})
    require(report["source_kind"] == ORIGIN, "static receipt origin")
    sha256(report["source_sha256"])
    scope, collectors, coverage, counts = (report[k] for k in ("scope", "collectors", "coverage", "observation_counts"))
    require(type(collectors) is dict and set(collectors) <= ROUTES, "static collector keys")
    allowed = (PACKAGE_COUNTS.union(*(ROUTE_COUNTS[k] for k in collectors))
               if scope == "package_changed_leaf_analysis" else SCOPES[scope])
    fields(counts, allowed)
    require(all(integer(v) >= 0 for v in counts.values()), "static count bound")
    for value in collectors.values():
        sha256(value)
    if scope == "package_changed_leaf_analysis":
        sha256(report["comparison_baseline_sha256"])
        require(coverage == "candidate_only" and report["profile_sha256"] is None and
                counts["analyzed_changed_leaf_digests"] + counts["unknown_changed_leaf_digests"] == counts["changed_leaf_digests"],
                "candidate coverage")
    else:
        sha256(report["profile_sha256"])
        expected_coverage = "profile_unreported" if scope == "capa_vivisect_format_unreported" else "scoped"
        require(report["comparison_baseline_sha256"] is None and coverage == expected_coverage and set(collectors) == {"capa" if scope in CAPA_SCOPES else scope}, "static scope")
    return counts, {"scope": scope, "coverage": coverage, "collector_sha256": collectors,
                    "source_sha256": report["source_sha256"], "profile_sha256": report["profile_sha256"],
                    "comparison_baseline_sha256": report["comparison_baseline_sha256"], "whole_artifact_coverage": "not_established"}
