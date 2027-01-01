#!/usr/bin/env python3
"""Qualification oracle kept outside the containing image and analyzer."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).parent
CAP = 32768
ANALYZER = "0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445"
HELPER = "62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c"
IMAGE = "60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
SCOPE = "declared_fixture_section_branchless_direct_calls"
SHA = re.compile(r"[0-9a-f]{64}")
SOURCE_FREEZE = "b7a9ececb512cbbd9dd1e83fde6ad222fd782cb5053113811993f2dff1e7ab00"
BUILD_AMENDMENT = "3fc9c1a92c0f8d7c15fdc74b79dbd697d7cff419f7572a347fd0b005e404a139"
BUILD = "29f497b52cb5a6a58e6363992da6d49540c82690f6625f8b4430a14f8ee15b02"
ORACLE = "885f19e6f8f56eca99d2f4cddc1d1291e85d6b21a53476a95b9a7d4b55f3145f"
CLASS = {"open": "file_open", "read": "file_read", "close": "file_close",
         "puts": "console_output", "putchar": "console_output",
         "socket": "socket_create", "connect": "socket_connect"}
REFUSALS = {"r3": "indirect_or_unknown_call", "r4": "unsupported_instruction",
            "r5": "ambiguous_function", "r6": "elf_span"}


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique(pairs):
    value = {}
    for key, item in pairs:
        assert key not in value
        value[key] = item
    return value


def load(path):
    with path.open("rb") as source:
        raw = source.read(CAP + 1)
    assert 0 < len(raw) <= CAP
    return json.loads(raw, object_pairs_hook=unique)


def verify_sources():
    assert file_hash(ROOT / "frozen_source_expectations.json") == SOURCE_FREEZE
    assert file_hash(ROOT / "build_profile_amendment.json") == BUILD_AMENDMENT
    assert file_hash(ROOT / "build-profile-v2.sh") == BUILD
    assert file_hash(ROOT / "expected.json") == ORACLE
    freeze = load(ROOT / "frozen_source_expectations.json")
    amendment = load(ROOT / "build_profile_amendment.json")
    assert amendment["source_expectations_frozen_sha256"] == SOURCE_FREEZE
    assert amendment["amended_build_recipe_sha256"] == BUILD
    contents = freeze["content_sha256"]
    assert set(contents) == {"build.sh", "expected.json"} | {
        "sources/" + p.name for p in (ROOT / "subjects").glob("*.c")}
    for path, digest in contents.items():
        current = "build-profile-original.sh" if path == "build.sh" else path.replace("sources/", "subjects/")
        assert file_hash(ROOT / current) == digest


def classes(api_names):
    return sorted({CLASS[name] for name in api_names})


def verify(record, inputs, expected, *, diagnostic=False):
    verify_sources()
    subjects, cases = inputs["subjects"], inputs["cases"]
    positive = {(row["baseline"], row["candidate"]): row for row in expected["pairs"]}
    negative = {(row["control"], row["candidate"]): row for row in expected["unsupported"]}
    assert set(positive).isdisjoint(negative)
    assert set(positive) | set(negative) == {(r["baseline"], r["candidate"]) for r in cases}
    assert set(record) == {"schema_version", "collector", "limits", "results"}
    assert record["schema_version"] == 1
    collector = record["collector"]
    assert set(collector) == {"analyzer_sha256", "helper_sha256", "runner_sha256", "image_sha256",
                              "objdump_sha256", "compiler_sha256", "inputs_sha256", "build_sha256"}
    assert all(isinstance(v, str) and SHA.fullmatch(v) for k, v in collector.items() if k != "image_sha256")
    assert collector["analyzer_sha256"] == ANALYZER == file_hash(ROOT / "analyzer.py")
    assert collector["helper_sha256"] == HELPER == file_hash(ROOT.parent / "structural-capture/capture.py")
    assert collector["runner_sha256"] == file_hash(ROOT / "capture_cases.py")
    assert collector["image_sha256"] == (None if diagnostic else IMAGE)
    assert collector["inputs_sha256"] == file_hash(ROOT / "inputs.json")
    assert collector["build_sha256"] == BUILD
    assert record["limits"] == {"functions": 64, "instructions": 4096, "section_bytes": 65536,
                                "artifact_bytes": 16777216, "tool_output_bytes": 1048576}
    results = record["results"]
    assert set(results) == {row["id"] for row in cases}
    for row in cases:
        case = results[row["id"]]
        pair = (row["baseline"], row["candidate"])
        assert case["artifact_execution"] == "not_run" and case["data_transfer"] == "not_established"
        assert case["scope"] == SCOPE
        assert set(case["artifact_sha256"]) == set(case["source_sha256"]) == {"baseline", "candidate"}
        for role in ("baseline", "candidate"):
            assert case["source_sha256"][role] == {
                name: file_hash(ROOT / "subjects" / (name + ".c")) for name in subjects[row[role]]}
            assert SHA.fullmatch(case["artifact_sha256"][role])
        if pair in positive:
            truth = positive[pair]
            assert case["status"] == "complete"
            assert case["reachable_delta"] == {
                "added": classes(truth["reachable_added"]), "removed": classes(truth["reachable_removed"])}
            assert case["artifact_sha256"]["baseline"] != case["artifact_sha256"]["candidate"]
            for role in ("baseline", "candidate"):
                obs = case[role]
                independent = expected["supported"][row[role]]
                assert obs["coverage"]["status"] == "complete" and obs["coverage"]["scope"] == SCOPE
                assert obs["artifact_sha256"] == case["artifact_sha256"][role]
                assert 0 < obs["coverage"]["section_bytes"] <= record["limits"]["section_bytes"]
                assert 0 < obs["coverage"]["instructions"] <= record["limits"]["instructions"]
                assert 0 < obs["reachable_functions"] <= obs["functions"] <= record["limits"]["functions"]
                assert obs["reachable_classes"] == classes(independent["reachable_api_set"])
                assert obs["linked_classes"] == classes(independent["linked_api_set"])
                assert obs["functions"] == len(independent["app_edges"])
                assert obs["reachable_functions"] == len(independent["app_edges"]) - len(independent.get("unreachable", []))
                assert set(obs["reachable_classes"]) <= set(obs["linked_classes"])
            assert case["baseline"]["linked_classes"] == case["candidate"]["linked_classes"]
        else:
            assert pair in negative
            assert case["status"] == "incomplete_or_refused" and case["reachable_delta"] is None
            assert "baseline" not in case and "candidate" not in case
            assert case["reason"] == REFUSALS[row["candidate"]]
    return record


def controls(record, inputs, expected, *, diagnostic=False):
    mutations = [
        ("collector", "analyzer_sha256", "0" * 64),
        ("collector", "inputs_sha256", "0" * 64),
        ("collector", "build_sha256", "0" * 64),
        ("results", "r2", "reachable_delta", {"added": [], "removed": []}),
        ("results", "r2", "baseline", "coverage", "status", "missing"),
        ("results", "r2", "candidate", "artifact_sha256", record["results"]["r2"]["baseline"]["artifact_sha256"]),
        ("results", "r3", "reachable_delta", {"added": [], "removed": []}),
        ("results", "r5", "status", "complete"),
        ("results", "r6", "source_sha256", "candidate", {}),
    ]
    for mutation in mutations:
        altered = deepcopy(record)
        slot = altered
        for key in mutation[:-2]:
            slot = slot[key]
        slot[mutation[-2]] = mutation[-1]
        try:
            verify(altered, inputs, expected, diagnostic=diagnostic)
        except (AssertionError, KeyError, TypeError):
            continue
        raise AssertionError("altered evidence accepted")
    return len(mutations)


def qualify(record, *, diagnostic=False):
    inputs, expected = load(ROOT / "inputs.json"), load(ROOT / "expected.json")
    result = verify(record, inputs, expected, diagnostic=diagnostic)
    print(json.dumps({"record": result, "altered_record_refusals": controls(
        result, inputs, expected, diagnostic=diagnostic)}, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-sources"]:
        verify_sources()
        print("independent frozen fixture source identities verified")
    elif len(sys.argv) == 3 and sys.argv[1] == "--local-diagnostic":
        qualify(load(Path(sys.argv[2])), diagnostic=True)
    elif len(sys.argv) == 2:
        qualify(load(Path(sys.argv[1])))
    else:
        raise SystemExit("invalid fixture qualification arguments")
