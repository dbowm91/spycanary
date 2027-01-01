"""Compare bounded, self-authored synthetic ELF import observations."""
import argparse
import hashlib
import json
import sys

from behavior_fixture import choice, fields, integer, object_pairs, sha256

MAX_INPUT = 16384
SCOPE = "dynamic_undefined_function_imports_only"
CLASSES = {"file_open", "file_read", "socket_create", "socket_connect"}
STATUS = {"complete", "not_collected", "unsupported", "truncated", "error"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def observation(raw):
    fields(raw, {"artifact_sha256", "source_sha256", "collector", "coverage", "evidence"})
    fields(raw["collector"], {"image_sha256", "analyzer_sha256", "compiler_sha256", "fixture_sha256"})
    collector = {key: sha256(value) for key, value in raw["collector"].items()}
    coverage = raw["coverage"]
    fields(coverage, {"status", "scope"})
    status = choice(coverage["status"], STATUS)
    scope = choice(coverage["scope"], {SCOPE}) if coverage["scope"] is not None else None
    evidence = raw["evidence"]
    if status == "complete":
        require(scope == SCOPE, "complete evidence needs declared scope")
        fields(evidence, {"analyzer_output_sha256", "dynamic_symbol_rows",
                          "undefined_function_names", "classes"})
        rows = integer(evidence["dynamic_symbol_rows"], 1)
        names = integer(evidence["undefined_function_names"])
        require(rows <= 4096 and names < rows, "symbol bound")
        fields(evidence["classes"], CLASSES)
        classes = {key: integer(value) for key, value in evidence["classes"].items()}
        require(all(value <= 1 for value in classes.values()) and
                sum(classes.values()) <= names, "inconsistent class counts")
        normalized = {"analyzer_output_sha256": sha256(evidence["analyzer_output_sha256"]),
                      "dynamic_symbol_rows": rows, "undefined_function_names": names,
                      "classes": classes}
    else:
        require(evidence is None, "incomplete evidence must not claim counts")
        normalized = None
    return {"artifact_sha256": sha256(raw["artifact_sha256"]),
            "source_sha256": sha256(raw["source_sha256"]),
            "collector": collector, "coverage": {"status": status, "scope": scope},
            "evidence": normalized}


def compare(raw):
    require(type(raw) is bytes and len(raw) <= MAX_INPUT, "input limit")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))
        fields(doc, {"schema_version", "source_kind", "baseline", "candidate"})
        require(integer(doc["schema_version"]) == 1 and
                doc["source_kind"] == "synthetic_elf_import_comparison", "unsupported comparison")
        before, after = observation(doc["baseline"]), observation(doc["candidate"])
    except (UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid comparison") from exc
    require(before["artifact_sha256"] != after["artifact_sha256"], "distinct artifacts required")
    complete = all(item["coverage"]["status"] == "complete" for item in (before, after))
    comparable = complete and before["collector"] == after["collector"]
    delta = None
    if comparable:
        a, b = before["evidence"]["classes"], after["evidence"]["classes"]
        delta = {key: b[key] - a[key] for key in sorted(CLASSES) if b[key] != a[key]}
    return {"schema_version": 1, "source_kind": "synthetic_elf_import_comparison",
            "input_sha256": hashlib.sha256(raw).hexdigest(), "baseline": before,
            "candidate": after, "class_delta": delta,
            "assessment": ("incomplete_comparison" if not complete else
                           "collector_mismatch" if not comparable else
                           "structural_change_observed" if delta else "no_structural_change_observed"),
            "artifact_execution": "not_run", "runtime_behavior": "untested",
            "data_transfer": "not_established",
            "limitations": ["declared_provenance_not_verified", "synthetic_observations_only",
                            "imports_not_invocation", "not_a_clean_or_malicious_verdict"]}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        result = compare(sys.stdin.buffer.read(MAX_INPUT + 1))
    except (ValueError, OSError):
        print("invalid synthetic structural comparison", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
