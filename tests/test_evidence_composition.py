"""Offline composition controls; no subject or collector executes."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent / "evidence-composition"
sys.path.insert(0, str(HERE))
import compose as c
import history


class EvidenceComposition(unittest.TestCase):
    def run_cli(self, contract, envelope, raw=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.json"
            path.write_bytes(c.canonical(contract))
            result = subprocess.run([sys.executable, "-B", str(HERE / "compose.py"),
                                     "--contract", str(path)],
                                    input=c.canonical(envelope) if raw is None else raw,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), c.LIMIT)
        return result.returncode, json.loads(result.stdout)

    def accepted(self, contract, envelope):
        status, report = self.run_cli(contract, envelope)
        self.assertEqual(status, 0)
        self.assertEqual(report, c.compose(contract, envelope))
        self.assertEqual(report["whole_artifact_coverage"], "not_established")
        for key in ("malicious_intent", "path_feasibility", "data_transfer"):
            self.assertEqual(report[key], "not_established")
        return report["channels"]

    def refused(self, contract, envelope, raw=None):
        status, report = self.run_cli(contract, envelope, raw)
        self.assertEqual(status, 1)
        self.assertEqual(report, c.refuse())

    def test_actual_historical_joint_scoped_receipts(self):
        contract, envelope = history.joint()
        channels = self.accepted(contract, envelope)
        self.assertEqual(channels["linked_capability"]["delta"], {})
        self.assertEqual(channels["possible_capability"]["delta"],
                         {"socket_connect": 1, "socket_create": 1})
        self.assertEqual(channels["file_io"]["delta"]["file_read:synthetic_private_file:succeeded"], 1)
        self.assertEqual(channels["socket"]["delta"],
                         {"socket_create": 1, "connect:controlled_local:failed": 1})
        self.assertEqual(channels["file_effect"]["coverage"], "not_collected")
        self.assertIsNone(channels["file_effect"]["delta"])

    def test_actual_historical_write_scoped_receipts(self):
        contract, envelope = history.writes("actual_private_write")
        channels = self.accepted(contract, envelope)
        self.assertEqual(channels["file_effect"]["delta"], {"synthetic_private_file": 1})
        self.assertEqual(channels["file_io"]["delta"]["file_write_bytes:synthetic_private_file"], 2)
        self.assertIsNone(channels["possible_capability"]["delta"])
        self.assertIsNone(channels["socket"]["delta"])
        for case in ("same_behavior", "denied_open", "intent_only", "zero_bytes"):
            case_contract, case_envelope = history.writes(case)
            self.assertEqual(self.accepted(case_contract, case_envelope)["file_effect"]["delta"], {})

    def test_actual_unsupported_receipt_and_missing_remain_distinct(self):
        contract, envelope = history.writes("unsupported_descriptor")
        del envelope["receipts"]["policy_deviation"]
        channels = self.accepted(contract, envelope)
        self.assertEqual(channels["file_io"]["coverage"], "unsupported")
        self.assertEqual(channels["file_effect"]["coverage"], "unsupported")
        self.assertEqual(channels["policy_deviation"]["coverage"], "not_collected")
        self.assertTrue(channels["policy_deviation"]["expected"])
        self.assertFalse(channels["socket"]["expected"])
        self.assertTrue(all(item["delta"] is None for item in channels.values()))

    def test_actual_cross_artifact_or_cross_collector_receipts_refused(self):
        contract, envelope = history.joint()
        other_contract, other_envelope = history.writes("actual_private_write")
        for key in ("file_io", "file_effect", "policy_deviation"):
            changed = deepcopy(envelope)
            changed["receipts"][key] = other_envelope["receipts"][key]
            self.refused(contract, changed)
            # Even an accidentally trusted foreign pin must not cross the pair boundary.
            wrong_contract = deepcopy(contract)
            wrong_contract["channels"][key] = other_contract["channels"][key]
            self.refused(wrong_contract, changed)
        changed = deepcopy(envelope)
        changed["receipts"]["file_io"]["artifact_sha256"] = other_contract["artifact_sha256"]
        self.refused(contract, changed)

    def test_handbuilt_same_pair_independent_incomplete_and_complete_channels(self):
        # This is a schema control, NOT collected runtime evidence.
        artifact = {"baseline": "1"*64, "candidate": "2"*64}
        provenance = {"collector_sha256": "3"*64, "scenario_sha256": "4"*64,
                      "policy_sha256": "5"*64, "source_receipt_sha256": "6"*64}
        contract, envelope = history.bundle(artifact, provenance, {
            "possible_capability": ("complete", {"file_read": 1}),
            "file_io": ("incomplete", None),
            "socket": ("error", None),
            "file_effect": ("complete", {}),
        })
        channels = self.accepted(contract, envelope)
        self.assertEqual(channels["possible_capability"]["delta"], {"file_read": 1})
        self.assertEqual(channels["file_effect"]["delta"], {})
        self.assertEqual(channels["file_io"]["coverage"], "incomplete")
        self.assertEqual(channels["socket"]["coverage"], "error")
        self.assertEqual(channels["linked_capability"]["coverage"], "not_collected")

    def test_tampered_pins_noncanonical_metrics_unknowns_and_bounds(self):
        contract, envelope = history.joint()
        for path, value in [
            (("provenance", "collector_sha256"), "0"*64),
            (("provenance", "scenario_sha256"), "0"*64),
            (("provenance", "policy_sha256"), "0"*64),
            (("provenance", "source_receipt_sha256"), "0"*64),
            (("coverage",), "unsupported"),
            (("delta",), {"private_path": 1}),
            (("delta",), {"file_read": True}),
            (("delta",), {"file_read": 0}),
            (("delta",), {"file_read": 2}),
            (("delta",), {"file_read": 1.0}),
        ]:
            changed = deepcopy(envelope)
            item = changed["receipts"]["possible_capability"]
            owner = item
            for key in path[:-1]:
                owner = owner[key]
            owner[path[-1]] = value
            self.refused(contract, changed)
            # Rehashing leaves the old provenance pin in force and cannot
            # legitimize an unsupported delta or unknown metric.
            altered = deepcopy(contract)
            altered["channels"]["possible_capability"]["receipt_sha256"] = c.digest(item)
            self.refused(altered, changed)
        changed = deepcopy(envelope)
        changed["receipts"]["file_io"]["delta"] = {"file_read:synthetic_private_file:succeeded": 4097}
        altered = deepcopy(contract)
        altered["channels"]["file_io"]["receipt_sha256"] = c.digest(changed["receipts"]["file_io"])
        self.refused(altered, changed)
        changed = deepcopy(envelope)
        changed["receipts"]["new_channel"] = changed["receipts"]["file_io"]
        self.refused(contract, changed)
        self.refused(contract, envelope, b'{"schema_version":1,"schema_version":1,"receipts":{}}')
        self.refused(contract, envelope, b" " * (c.LIMIT+1))
        self.refused(contract, envelope, b'{"schema_version":NaN,"receipts":{}}')


if __name__ == "__main__":
    unittest.main()
