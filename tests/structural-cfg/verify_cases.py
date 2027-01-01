#!/usr/bin/env python3
"""Independent expected outcomes are evaluated only after contained capture."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).parent
CAP = 32768
ANALYZER = "5fa87f171648c1d1c862b4a5469123ed11c247aa16fd351d100abb1d6d019238"
BASELINE = "0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445"
HELPER = "62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c"
IMAGE = "60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
SCOPE = "declared_fixture_section_direct_cfg_possible_reach"
SHA = re.compile(r"[0-9a-f]{64}")
FROZEN = {
    "independent-source.json": "af0d854a5556806449784091616b480796fff317a19085797f914a87f06f4dab",
    "independent-expected-raw.json": "5da5540329bff8dc14aa7000d61cb0625fc149fb66bdab51d0a338094780b9c6",
    "independent-expected-normalized.json": "80645255e506fb5884fdee1f9713ebe0da524f418d1c4067df85b8c55e7e9db8",
    "independent-f2-source.json": "ae5ab1ef5ab4faa8efe8271079f7525519178aabc7d6e2dd476e1b885d57b664",
    "independent-f2-expected.json": "d8f0ed0df20016e88e46df9ed75a27cd72ed6661dbed8285090e614a701e7faf",
    "build.sh": "dad1e1094cc258d2bf6f8da867cad1bd9bdf582f510e7f0d325bbe1e274405f3",
    "inputs.json": "83fde282cb5e3a4a403c7ff68d0c701cf1efa66fdc851e2b5e5442354ad3db67",
}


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
    for path, digest in FROZEN.items():
        assert file_hash(ROOT / path) == digest
    original = load(ROOT / "independent-source.json")
    followup = load(ROOT / "independent-f2-source.json")
    assert original["analyzer_sha256"] == followup["analyzer_sha256"] == ANALYZER
    assert original["compiler_args"] == followup["compiler_args"]
    sources = original["subjects"] | followup["subjects"]
    assert set(sources) == {path.name for path in (ROOT / "subjects").iterdir() if path.is_file()}
    for path, content in sources.items():
        assert (ROOT / "subjects" / path).read_bytes() == content.encode()


def expectations():
    cases = load(ROOT / "independent-expected-normalized.json")["cases"]
    # The independent c oracle states console is possible and skipped
    # file_open only linked; b_base is the same baseline as case b.
    cases["c"]["baseline"] = cases["b"]["baseline"]
    cases["c"]["possible_delta"] = {"added": [], "removed": []}
    cases["d"]["allowed_refusals"] = ["indirect_or_unknown_call"]
    cases["e"]["allowed_refusals"] = ["out_of_scope_branch"]
    cases["f"]["allowed_refusals"] = ["required_sections", "invalid_instruction_boundary"]
    # Follow-up was independently frozen after original f's scope refusal,
    # before inspecting f2. It is not part of the original blind set.
    followup = load(ROOT / "independent-f2-expected.json")
    assert followup["case"] == "f2"
    cases["f2"] = {**followup["expected"], "allowed_refusals": ["invalid_instruction_boundary"]}
    return cases


def verify(record, inputs, expected):
    verify_sources()
    subjects, cases = inputs["subjects"], inputs["cases"]
    assert set(record) == {"schema_version", "collector", "limits", "results"}
    assert record["schema_version"] == 2
    collector = record["collector"]
    assert set(collector) == {"analyzer_sha256", "baseline_sha256", "helper_sha256",
                              "runner_sha256", "image_sha256", "objdump_sha256",
                              "compiler_sha256", "inputs_sha256", "build_sha256"}
    assert all(isinstance(v, str) and SHA.fullmatch(v) for v in collector.values())
    assert collector["analyzer_sha256"] == ANALYZER == file_hash(ROOT / "analyzer_cfg.py")
    assert collector["baseline_sha256"] == BASELINE == file_hash(ROOT.parent / "structural-generic/analyzer.py")
    assert collector["helper_sha256"] == HELPER == file_hash(ROOT.parent / "structural-capture/capture.py")
    assert collector["runner_sha256"] == file_hash(ROOT / "capture_cases.py")
    assert collector["image_sha256"] == IMAGE
    assert collector["inputs_sha256"] == file_hash(ROOT / "inputs.json")
    assert collector["build_sha256"] == file_hash(ROOT / "build.sh")
    assert record["limits"] == {"functions": 64, "instructions": 4096, "section_bytes": 65536,
                                "artifact_bytes": 16777216, "tool_output_bytes": 1048576, "cfg_edges": 8192}
    results = record["results"]
    assert set(results) == set(expected) == {row["id"] for row in cases}
    for row in cases:
        case, truth = results[row["id"]], expected[row["id"]]
        assert case["artifact_execution"] == "not_run" and case["data_transfer"] == "not_established"
        assert case["path_feasibility"] == "not_established" and case["schema_version"] == 2
        assert case["scope"] == SCOPE and case["status"] == truth["status"]
        assert set(case["artifact_sha256"]) == set(case["source_sha256"]) == {"baseline", "candidate"}
        for role in ("baseline", "candidate"):
            assert case["source_sha256"][role] == {
                name: file_hash(ROOT / "subjects" / name) for name in subjects[row[role]]}
            assert SHA.fullmatch(case["artifact_sha256"][role])
        assert case["possible_delta"] == truth["possible_delta"]
        if case["status"] == "complete":
            assert case["artifact_sha256"]["baseline"] != case["artifact_sha256"]["candidate"]
            for role in ("baseline", "candidate"):
                obs = case[role]
                assert obs["coverage"]["status"] == "complete" and obs["coverage"]["scope"] == SCOPE
                assert obs["artifact_sha256"] == case["artifact_sha256"][role]
                assert 0 < obs["coverage"]["section_bytes"] <= record["limits"]["section_bytes"]
                assert 0 < obs["coverage"]["instructions"] <= record["limits"]["instructions"]
                assert 0 <= obs["coverage"]["cfg_edges"] <= record["limits"]["cfg_edges"]
                assert 0 < obs["possible_functions"] <= obs["functions"] <= record["limits"]["functions"]
                assert 0 < obs["possible_instructions"] <= obs["coverage"]["instructions"]
                assert obs["possible_classes"] == truth[role]["possible_classes"]
                assert obs["linked_classes"] == truth[role]["linked_classes"]
                assert set(obs["possible_classes"]) <= set(obs["linked_classes"])
        else:
            assert case["status"] == "incomplete_or_refused" and case["possible_delta"] is None
            assert "baseline" not in case and "candidate" not in case
            if "allowed_refusals" in truth:
                assert case["reason"] in truth["allowed_refusals"]
    return record


def controls(record, inputs, expected):
    positive = next(k for k, v in expected.items() if v["status"] == "complete"
                    and v["possible_delta"]["added"])
    negative = next(k for k, v in expected.items() if v["status"] == "incomplete_or_refused")
    mutations = [
        ("collector", "analyzer_sha256", "0" * 64),
        ("collector", "baseline_sha256", "0" * 64),
        ("collector", "inputs_sha256", "0" * 64),
        ("results", positive, "possible_delta", {"added": [], "removed": []}),
        ("results", positive, "path_feasibility", "proven"),
        ("results", positive, "artifact_execution", "ran"),
        ("results", positive, "candidate", "coverage", "status", "missing"),
        ("results", positive, "candidate", "artifact_sha256", record["results"][positive]["baseline"]["artifact_sha256"]),
        ("results", negative, "possible_delta", {"added": [], "removed": []}),
        ("results", negative, "status", "complete"),
    ]
    for mutation in mutations:
        altered = deepcopy(record)
        slot = altered
        for key in mutation[:-2]:
            slot = slot[key]
        slot[mutation[-2]] = mutation[-1]
        try:
            verify(altered, inputs, expected)
        except (AssertionError, KeyError, TypeError):
            continue
        raise AssertionError("altered evidence accepted")
    return len(mutations)


if __name__ == "__main__":
    if sys.argv[1:] == ["--verify-sources"]:
        verify_sources()
        print("independent frozen CFG fixture source identities verified")
    elif len(sys.argv) == 2:
        inputs, expected = load(ROOT / "inputs.json"), expectations()
        result = verify(load(Path(sys.argv[1])), inputs, expected)
        print(json.dumps({"record": result, "altered_record_refusals": controls(
            result, inputs, expected)}, sort_keys=True))
    else:
        raise SystemExit("invalid fixture qualification arguments")
