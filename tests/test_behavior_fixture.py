import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
from behavior_fixture import MAX_BYTES, MAX_EVENTS, MAX_GAP, normalize


def start(seq=1, process=31, parent=None):
    return {"seq": seq, "kind": "process_start", "process": process, "parent": parent}


def read(seq, process=31, category="synthetic_private_file", outcome="succeeded", count=19):
    return {"seq": seq, "kind": "file_read", "process": process,
            "category": category, "outcome": outcome, "bytes_read": count}


def connect(seq, process=31, endpoint="controlled_local", outcome="succeeded"):
    return {"seq": seq, "kind": "connect", "process": process,
            "endpoint": endpoint, "outcome": outcome}


def encode(events, **overrides):
    return json.dumps({"schema_version": 1, "source_kind": "synthetic_fixture",
                       "declared_subject_sha256": "c" * 64, "events": events,
                       **overrides}).encode()


class BehaviorFixtureTests(unittest.TestCase):
    def test_unknown_subject_leads_without_known_digest(self):
        events = [start(process=807), read(2, process=807),
                  connect(3, process=807, endpoint="nonlocal_denied", outcome="denied"),
                  connect(4, process=807)]
        raw = encode(events, declared_subject_sha256="1" * 64)
        result = normalize(raw)
        self.assertEqual(result["fixture_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["events"], events)
        self.assertEqual(result["runtime_behavior"], "untested")
        self.assertEqual(result["capture_status"], "not_collected")
        self.assertEqual(result["data_transfer"], "not_established")
        self.assertEqual(result["temporal_leads"], [
            {"kind": "read_then_connect_temporal_lead", "process": 807,
             "read_seq": 2, "connect_seq": 3, "connect_outcome": "denied"},
            {"kind": "read_then_connect_temporal_lead", "process": 807,
             "read_seq": 2, "connect_seq": 4, "connect_outcome": "succeeded"},
        ])
        self.assertEqual(normalize(raw), result)

    def test_negative_controls(self):
        for events in (
            [start(), read(2, outcome="denied", count=0), connect(3)],
            [start(), read(2, count=0), connect(3)],
            [start(), read(2, category="synthetic_public_file"), connect(3)],
            [start(), connect(2), read(3)],
            [start(), start(2, 32, 31), read(3), connect(4, process=32)],
        ):
            with self.subTest(events=events):
                self.assertEqual(normalize(encode(events))["temporal_leads"], [])

    def test_gap_bound_and_latest_read(self):
        events = [start(), read(2), read(3, category="synthetic_project_file")]
        events.extend(connect(seq) for seq in range(4, 4 + MAX_GAP))
        events.append(connect(4 + MAX_GAP))
        leads = normalize(encode(events))["temporal_leads"]
        self.assertEqual(len(leads), MAX_GAP)
        self.assertEqual(leads[-1]["connect_seq"], 3 + MAX_GAP)
        self.assertTrue(all(lead["read_seq"] == 3 for lead in leads))

    def test_lifecycle_and_bad_inputs(self):
        exit_event = {"seq": 2, "kind": "process_exit", "process": 31}
        bad = [
            [start(), exit_event, start(3, 31, 31)],
            [start(), exit_event, connect(3)],
            [start(), start(2, 32, 99)],
            [start(), connect(3)],
            [start(), connect(2, endpoint="nonlocal_denied")],
            [start(), read(2, outcome="failed", count=2)],
            [start(), read(2, count=True)],
            [start(), {**connect(2), "url": "https://example.invalid"}],
            [start(), *[connect(seq) for seq in range(2, MAX_EVENTS + 2)]],
        ]
        for events in bad:
            with self.subTest(events=events[:4]):
                with self.assertRaises(ValueError):
                    normalize(encode(events))
        for raw in (
            b"x" * (MAX_BYTES + 1),
            b'{"schema_version":1,"schema_version":1}',
            encode([start()], schema_version=True),
            encode([start()], source_kind="runtime"),
            encode([start()], declared_subject_sha256="f" * 63),
        ):
            with self.assertRaises(ValueError):
                normalize(raw)

    def test_cli(self):
        args = [sys.executable, str(ROOT / "pipeline" / "behavior_fixture.py")]
        raw = encode([start(), read(2), connect(3)])
        valid = subprocess.run(args, input=raw, capture_output=True, check=True)
        self.assertEqual(json.loads(valid.stdout), normalize(raw))
        invalid = subprocess.run(args, input=b"wrong", capture_output=True)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertEqual(invalid.stdout, b"")
        self.assertNotIn(b"wrong", invalid.stderr)


if __name__ == "__main__":
    unittest.main()
