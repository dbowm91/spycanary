import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
import behavior_compare as MOD


POLICY = {"expected_file_classes": ["synthetic_project_file", "synthetic_public_file"],
          "expected_connection_classes": ["controlled_local"]}


def base_events():
    return [
        {"seq": 1, "kind": "process_start", "process": 7, "parent": None},
        {"seq": 2, "kind": "file_read", "process": 7, "category": "synthetic_project_file",
         "outcome": "succeeded", "bytes_read": 8},
        {"seq": 3, "kind": "connect", "process": 7, "endpoint": "controlled_local",
         "outcome": "succeeded"},
        {"seq": 4, "kind": "process_exit", "process": 7},
    ]


def record(artifact, version, events):
    return {
        "artifact_sha256": artifact * 64, "version": version,
        "scenario_sha256": "b" * 64, "collector_sha256": "c" * 64,
        "policy_sha256": MOD.digest(POLICY),
        "coverage": {"status": "complete", "channels": ["process", "file_read", "connect"],
                     "lost_events": 0},
        "fixture": {"schema_version": 1, "source_kind": "synthetic_fixture",
                    "declared_subject_sha256": artifact * 64, "events": events},
    }


def fixture():
    return {"schema_version": 1, "source_kind": "synthetic_fixture_comparison",
            "policy": copy.deepcopy(POLICY),
            "baseline": record("1", "1.0", base_events()),
            "candidate": record("2", "1.1", base_events())}


def encoded(doc):
    return json.dumps(doc).encode()


class ComparisonTests(unittest.TestCase):
    def test_disclosed_expected_telemetry_stays_nonverdict(self):
        doc = fixture()
        raw = encoded(doc)
        result = MOD.compare(raw)
        self.assertEqual(result["input_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["assessment"], "no_policy_deviation_observed")
        self.assertEqual(result["count_delta"], {})
        self.assertEqual(result["candidate"]["temporal_lead_count"], 1)
        self.assertEqual(result["policy_deviation_delta"], {})
        self.assertEqual(result["data_transfer"], "not_established")
        self.assertEqual(result["runtime_behavior"], "untested")
        self.assertNotIn("events", result["candidate"])
        self.assertNotIn("fixture", result["candidate"])

    def test_unexpected_read_and_undeclared_destination_attempt(self):
        doc = fixture()
        events = doc["candidate"]["fixture"]["events"]
        events[1]["category"] = "synthetic_private_file"
        events[2].update(endpoint="nonlocal_denied", outcome="denied")
        result = MOD.compare(encoded(doc))
        self.assertEqual(result["assessment"], "policy_deviation_observed")
        self.assertEqual(result["policy_deviation_delta"],
                         {"file_read:synthetic_private_file:succeeded": 1,
                          "connect:nonlocal_denied:denied": 1})
        self.assertEqual(result["count_delta"]["connect:controlled_local:succeeded"], -1)
        self.assertEqual(result["candidate"]["temporal_lead_count"], 1)
        self.assertEqual(result["data_transfer"], "not_established")

    def test_missing_loss_and_open_process_preclude_comparison(self):
        doc = fixture()
        doc["candidate"]["fixture"] = None
        doc["candidate"]["coverage"] = {"status": "not_collected", "channels": [],
                                        "lost_events": None}
        result = MOD.compare(encoded(doc))
        self.assertEqual(result["assessment"], "incomplete_comparison")
        self.assertIsNone(result["count_delta"])
        self.assertIsNone(result["candidate"]["counts"])

        doc = fixture()
        doc["candidate"]["fixture"]["events"].pop()
        with self.assertRaises(ValueError):
            MOD.compare(encoded(doc))
        doc["candidate"]["coverage"].update(status="incomplete", lost_events=1)
        result = MOD.compare(encoded(doc))
        self.assertEqual(result["assessment"], "incomplete_comparison")
        self.assertIsNone(result["policy_deviation_delta"])
        doc["candidate"]["coverage"].update(status="error", lost_events=None)
        self.assertEqual(MOD.compare(encoded(doc))["assessment"], "incomplete_comparison")

    def test_provenance_and_malformed_mismatches_refused(self):
        mutations = [
            ("scenario_sha256", "d" * 64), ("collector_sha256", "d" * 64),
            ("policy_sha256", "d" * 64), ("artifact_sha256", "d" * 64),
            ("version", "1.0"), ("version", "arbitrary secret"),
        ]
        for key, value in mutations:
            doc = fixture()
            doc["candidate"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                MOD.compare(encoded(doc))
        doc = fixture()
        doc["candidate"]["coverage"]["channels"].remove("connect")
        with self.assertRaises(ValueError):
            MOD.compare(encoded(doc))
        doc = fixture()
        doc["candidate"]["coverage"]["lost_events"] = 1
        with self.assertRaises(ValueError):
            MOD.compare(encoded(doc))
        for length in (0, 1, 25):
            with self.assertRaises(ValueError):
                MOD.compare(encoded(fixture())[:length])
        with self.assertRaises(ValueError):
            MOD.compare(b" " * (MOD.MAX_INPUT + 1))

    def test_no_raw_path_payload_or_secret_and_cli(self):
        doc = fixture()
        event = doc["candidate"]["fixture"]["events"][1]
        event["path"] = "/synthetic/private/secret"
        event["payload"] = "do-not-retain"
        command = [sys.executable, "-B", str(ROOT / "pipeline/behavior_compare.py")]
        bad = subprocess.run(command, input=encoded(doc), capture_output=True)
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stdout, b"")
        self.assertNotIn(b"secret", bad.stderr)
        good = subprocess.run(command, input=encoded(fixture()), capture_output=True, check=True)
        result = json.loads(good.stdout)
        self.assertEqual(result["assessment"], "no_policy_deviation_observed")
        self.assertNotIn(b"bytes_read", good.stdout)
        self.assertNotIn(b'"process":7', good.stdout)


if __name__ == "__main__":
    unittest.main()
