import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


class DiscoveryCompare(unittest.TestCase):
    def test_static_only_missing_channels_and_pin_mismatch(self):
        artifacts = {"baseline": "a" * 64, "candidate": "b" * 64}
        scenario = "c" * 64
        receipts = {"static": {role: {"artifact_sha256": artifact, "scenario_sha256": scenario,
                                     "report": {"source_sha256": "d" * 64, "collector_sha256": None,
                                                "scope": "direct_symbolized_calls_in_declared_function",
                                                "direct_named_call_sites": 1 if role == "baseline" else 2}}
                               for role, artifact in artifacts.items()}}
        contract = {"schema_version": 1, "source_kind": "reconstructed_sanitized_metadata",
                    "artifact_sha256": artifacts, "scenario_sha256": scenario,
                    "receipt_sha256": {channel: {role: hashlib.sha256(canonical(receipts[channel][role])).hexdigest()
                                                  if channel in receipts else None for role in artifacts}
                                       for channel in ("static", "syscall", "packet")}}
        envelope = {"schema_version": 1, "receipts": receipts}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "contract.json"
            path.write_bytes(canonical(contract))
            argv = [sys.executable, str(ROOT / "pipeline/discovery_compare.py"), "--contract", str(path)]
            result = json.loads(subprocess.run(argv, input=canonical(envelope), capture_output=True,
                                               check=True, timeout=10).stdout)
            self.assertEqual(result["channels"]["static"]["delta"], {"direct_named_call_sites": 1})
            self.assertEqual(result["channels"]["syscall"], {"status": "incomplete", "delta": None})
            self.assertIsNone(result["discovery_lead"])
            self.assertEqual(result["privacy_verdict"], "not_established")
            receipts["static"]["candidate"]["report"]["direct_named_call_sites"] = 3
            refused = subprocess.run(argv, input=canonical(envelope), capture_output=True, timeout=10)
            self.assertEqual(refused.returncode, 1)
            self.assertIsNone(json.loads(refused.stdout)["discovery_lead"])

    def test_retained_reports_share_the_existing_contract(self):
        scenario = "c" * 64
        tool = "d" * 64
        artifact = {"baseline": "a" * 64, "candidate": "b" * 64}
        def capa(role, n):
            return {"artifact_sha256": artifact[role], "tool_sha256": tool,
                    "native_format": "pe", "coverage": "analyzer_completed", "reason": None,
                    "limitations": [], "runtime_behavior": "untested", "data_transfer": "not_established",
                    "findings": [{"rule": "generic file write", "namespace": "host-interaction/file-system/write", "matches": n}]}

        argv = [sys.executable, str(ROOT / "pipeline/discovery_compare.py")]
        def produce(doc, pin=None):
            raw = canonical(doc)
            return subprocess.run(argv + ["--scenario-sha256", scenario, "--static-report-sha256",
                                          pin or hashlib.sha256(raw).hexdigest()], input=raw,
                                  capture_output=True, timeout=10)

        report = {"schema_version": 1, "analyzer": "capa", "version": "10.0.0", "backend": "vivisect",
                  "baseline": capa("baseline", 1), "candidate": capa("candidate", 2)}
        result = produce(report)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(produce(report, "0" * 64).returncode, 1)
        receipts = json.loads(result.stdout)["receipts"]["static"]
        with tempfile.TemporaryDirectory() as d:
            def compare(receipts, artifacts):
                contract = {"schema_version": 1, "source_kind": "analyst_declared", "artifact_sha256": artifacts,
                            "scenario_sha256": scenario, "receipt_sha256": {channel: {
                                role: hashlib.sha256(canonical(receipts[role])).hexdigest() if channel == "static" and role in receipts else None
                                for role in artifacts} for channel in ("static", "syscall", "packet")}}
                path = Path(d) / "contract.json"
                path.write_bytes(canonical(contract))
                result = subprocess.run(argv + ["--contract", str(path)], input=canonical({"schema_version": 1, "receipts": {"static": receipts}}),
                                        capture_output=True, timeout=10)
                return result.returncode, json.loads(result.stdout)
            code, result = compare(receipts, artifact)
            self.assertEqual(code, 0)
            self.assertEqual(result["channels"]["static"]["delta"], {"capability_match_locations": 1, "file_write_match_locations": 1})
            self.assertIsNone(result["discovery_lead"])
            report["candidate"].pop("native_format")
            mixed = json.loads(produce(report).stdout)["receipts"]["static"]
            code, result = compare(mixed, artifact)
            self.assertEqual(code, 0)
            self.assertIsNone(result["channels"]["static"]["delta"])

            # A router report has candidate-only new-leaf evidence, including aliases
            # and an unsupported changed component; a baseline scan is not implied.
            leaf = "e" * 64
            def row(n, physical, sha):
                return {"id": n, "physical_id": physical, "parent_id": 0 if n else None, "sha256": sha}
            def inventory(rows):
                return {"schema": 1, "profile": "stream-xz-v1", "components": rows,
                        "coverage": [{"container": 0, "complete": True}]}
            evidence = capa("candidate", 2)
            evidence["artifact_sha256"] = leaf
            package = {"schema_version": 1, "profile": "changed_leaf_static_v1", "runtime_behavior": "untested",
                       "data_transfer": "not_established", "whole_artifact_coverage": "not_established",
                       "baseline": inventory([row(0, 0, artifact["baseline"]), row(1, 1, "f" * 64)]),
                       "candidate": inventory([row(0, 0, artifact["candidate"]), row(1, 1, leaf),
                                               row(2, 1, leaf), row(3, 3, "1" * 64)]),
                       "changed_leaf_analysis": [{"component_sha256": leaf, "component_ids": [1, 2], "route": "capa",
                                                  "status": "analyzer_completed", "evidence": evidence},
                                                 {"component_sha256": "1" * 64, "component_ids": [3], "route": None,
                                                  "status": "unrouted", "evidence": None}]}
            candidate = json.loads(produce(package).stdout)["receipts"]["static"]
            code, result = compare(candidate, artifact)
            self.assertEqual(code, 0)
            static = result["channels"]["static"]
            self.assertIsNone(static["delta"])
            counts = static["observations"]["candidate"]
            self.assertEqual(counts["changed_leaf_digests"], 2)
            self.assertEqual(counts["changed_leaf_additional_references"], 1)
            self.assertEqual(counts["unknown_changed_leaf_digests"], 1)
            self.assertEqual(counts["file_write_match_locations"], 2)
            self.assertNotIn("direct_named_call_sites", counts)
            self.assertNotIn("baseline", static["observations"])
            self.assertIsNone(result["discovery_lead"])
            self.assertEqual(compare(candidate, {**artifact, "baseline": "0" * 64})[0], 1)
            package["changed_leaf_analysis"][0]["component_ids"] = [1]
            self.assertEqual(produce(package).returncode, 1)


if __name__ == "__main__":
    unittest.main()
