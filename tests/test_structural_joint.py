import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).parent / "structural-joint"
spec = importlib.util.spec_from_file_location("joint_compare", ROOT / "joint_compare.py")
joint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(joint)
RUNNER = "a" * 64


def evidence():
    static = {"schema_version": 1, "scope": "fixed_branchless_named_direct_calls_from_main",
              "source_sha256": joint.SOURCE, "collector": {
                  "image_sha256": joint.IMAGE, "objdump_sha256": "a" * 64,
                  "readelf_sha256": "b" * 64, "compiler_sha256": "c" * 64,
                  "fixture_sha256": joint.FLOW, "helper_sha256": joint.HELPER},
              "same_imports": True, "reachable_delta": ["console_output"], "negative_refusals": 5,
              "artifact_execution": "not_run", "runtime_behavior": "untested", "data_transfer": "not_established"}
    runtime = {"scope": "fixed_benign_console_stdout_only", "collector": {
        "image_sha256": joint.IMAGE, "source_sha256": joint.SOURCE,
        "runner_sha256": RUNNER, "python_sha256": "d" * 64}}
    for name, identity in (("baseline", "e" * 64), ("candidate", "f" * 64)):
        candidate = name == "candidate"
        static[name] = {"artifact_sha256": identity, "import_output_sha256": "9" * 64,
                        "function_output_sha256": {n: "8" * 64 for n in joint.NAMES},
                        "functions": 4, "reachable_functions": 4 if candidate else 2,
                        "linked_direct_call_classes": joint.CLASSES,
                        "reachable_direct_call_classes": joint.CLASSES if candidate else joint.CLASSES[1:]}
        runtime[name] = {"coverage": "complete", "artifact_before_sha256": identity,
                         "artifact_after_sha256": identity, "stdout_bytes": 17 if candidate else 0,
                         "marker_seen": candidate, "stderr_bytes": 0, "exit_code": 0}
    return {"static": static, "runtime": runtime}


class JointComparison(unittest.TestCase):
    def test_complete_pair_and_no_raw_contents(self):
        pair = evidence()
        result = joint.compare(pair, RUNNER)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["joint_delta"], ["console_output"])
        self.assertEqual(result["baseline"]["stdout_bytes"], 0)
        self.assertEqual(result["candidate"]["stdout_bytes"], 17)
        self.assertEqual(result["data_transfer"], "not_established")
        self.assertNotIn("synthetic marker", json.dumps(result))
        self.assertEqual(joint.controls(pair, RUNNER), 14)

    def test_invalid_shape_never_comparable(self):
        for mutation in ({}, None, [], {"runtime": {}}, {"static": None, "runtime": None}):
            with self.subTest(value=mutation):
                self.assertIsNone(joint.compare(mutation, RUNNER)["joint_delta"])
        pair = evidence()
        pair["runtime"]["candidate"]["raw_stdout"] = "must not be revealed"
        self.assertIsNone(joint.compare(pair, RUNNER)["joint_delta"])
        self.assertNotIn("must not be revealed", json.dumps(joint.compare(pair, RUNNER)))

    def test_mismatched_static_reachability_or_coverage(self):
        pair = evidence()
        for key, value in (("reachable_functions", 2), ("reachable_direct_call_classes", joint.CLASSES[1:]),
                           ("function_output_sha256", {"main": "c" * 64})):
            bad = copy.deepcopy(pair)
            bad["static"]["candidate"][key] = value
            self.assertIsNone(joint.compare(bad, RUNNER)["joint_delta"])
        pair["static"]["artifact_execution"] = "ran"
        self.assertIsNone(joint.compare(pair, RUNNER)["joint_delta"])

    def test_distinct_artifacts_and_exact_types(self):
        pair = evidence()
        pair["static"]["candidate"]["artifact_sha256"] = pair["static"]["baseline"]["artifact_sha256"]
        pair["runtime"]["candidate"]["artifact_before_sha256"] = pair["runtime"]["baseline"]["artifact_before_sha256"]
        pair["runtime"]["candidate"]["artifact_after_sha256"] = pair["runtime"]["baseline"]["artifact_after_sha256"]
        self.assertIsNone(joint.compare(pair, RUNNER)["joint_delta"])
        pair = evidence()
        pair["runtime"]["baseline"]["exit_code"] = False
        self.assertIsNone(joint.compare(pair, RUNNER)["joint_delta"])
        self.assertIsNone(joint.compare(evidence(), "0" * 64)["joint_delta"])

    def test_record_input_bound_duplicate_keys(self):
        self.assertEqual(joint.parse_record(json.dumps(evidence()).encode()), evidence())
        for raw in (b"", b" " * (joint.LIMIT + 1), b'{"static": {}, "static": {}}', b'{"runtime":{"a":1,"a":2}}'):
            with self.subTest(raw=raw[:32]), self.assertRaises(ValueError):
                joint.parse_record(raw)


if __name__ == "__main__":
    unittest.main()
