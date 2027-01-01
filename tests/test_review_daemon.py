from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
from discover_npm import canonical
from review_daemon import (REF_URL, RAW_ROOT, REPOSITORY, SnapshotLedger, SnapshotRefresh, poll_once,
                           read_snapshot)
from review_queue import build_job, encode_queue, job_identity

PROFILE = "owner-local-review-v1"
ARTIFACT = "claude-code-linux-x64-package-members"
VERSION = "2.1.358"
NAME = ARTIFACT + "--" + VERSION + ".json"
A, B = "a" * 40, "b" * 40
SETTINGS = {"schema_version": 1, "repository": REPOSITORY,
            "profiles": [PROFILE], "artifact_ids": [ARTIFACT]}
# The fake HTTPS response represents the exact repository blob, not a Windows checkout with CRLF conversion.
RECORD = subprocess.check_output(["git", "show", "HEAD:docs/data/records/" + NAME], cwd=ROOT)
RECORD_SHA = hashlib.sha256(RECORD).hexdigest()
JOB = build_job(json.loads(RECORD), RECORD, PROFILE)
POLICY = {"schema_version": 1, "enabled": True, "review_profile_id": PROFILE,
          "artifact_ids": [ARTIFACT],
          "records": [{"artifact_id": ARTIFACT, "version": VERSION, "record_sha256": RECORD_SHA}]}


class Fake:
    def __init__(self, commit=A, enabled=True):
        self.commit = commit
        self.final_commit = commit
        self.queue = encode_queue([JOB] if enabled else [])
        self.policy = {**POLICY, "enabled": enabled}
        self.record = RECORD
        self.calls = []
        self.head_calls = 0

    def __call__(self, url, maximum, deadline):
        self.calls.append(url)
        if url == REF_URL:
            self.head_calls += 1
            sha = self.commit if self.head_calls % 2 == 1 else self.final_commit
            return canonical({"ref": "refs/heads/main", "object": {"type": "commit", "sha": sha}})
        root = RAW_ROOT + self.commit + "/"
        values = {
            root + "docs/api/v1/review-jobs.json": self.queue,
            root + "pipeline/review-policy.json": canonical(self.policy),
            root + "docs/data/records/" + quote(NAME, safe=""): self.record,
        }
        if url not in values:
            raise AssertionError("unexpected URL: " + url)
        return values[url]


class SnapshotTests(unittest.TestCase):
    def test_pins_every_fetch_and_rechecks_head(self):
        fake = Fake()
        self.assertEqual(read_snapshot(SETTINGS, fake), (A, [JOB]))
        self.assertEqual(fake.calls, [
            REF_URL, RAW_ROOT + A + "/docs/api/v1/review-jobs.json",
            RAW_ROOT + A + "/pipeline/review-policy.json",
            RAW_ROOT + A + "/docs/data/records/" + quote(NAME, safe=""), REF_URL,
        ])
        fake = Fake()
        fake.final_commit = B
        with self.assertRaisesRegex(ValueError, "main moved"):
            read_snapshot(SETTINGS, fake)

    def test_rejects_invalid_ref_before_any_raw_request(self):
        fake = Fake(commit="../untrusted")
        with self.assertRaises(ValueError):
            read_snapshot(SETTINGS, fake)
        self.assertEqual(fake.calls, [REF_URL])

    def test_empty_policy_never_fetches_record(self):
        fake = Fake(enabled=False)
        self.assertEqual(read_snapshot(SETTINGS, fake), (A, []))
        self.assertEqual(len(fake.calls), 4)
        fake = Fake(enabled=False)
        fake.queue = encode_queue([JOB])
        with self.assertRaisesRegex(ValueError, "policy disagree"):
            read_snapshot(SETTINGS, fake)

    def test_tampering_and_local_allowlist(self):
        for field, value in (("artifact_id", "../other"), ("version", "../1.0"),
                             ("record_sha256", "0" * 64), ("review_profile_id", "other"),
                             ("source_url", "https://evil.example/x"),
                             ("command", "arbitrary"), ("operator_override", True),
                             ("schedule", {"windows": []}), ("priority", "urgent")):
            with self.subTest(field=field):
                changed = {**JOB, field: value}
                changed["job_id"] = job_identity({k: v for k, v in changed.items() if k != "job_id"})
                fake = Fake()
                fake.queue = encode_queue([changed])
                with self.assertRaises(ValueError):
                    read_snapshot(SETTINGS, fake)
                self.assertFalse(any("evil.example" in url or ".." in url for url in fake.calls))
        fake = Fake()
        fake.record += b" "
        with self.assertRaisesRegex(ValueError, "record digest"):
            read_snapshot(SETTINGS, fake)
        with self.assertRaises(ValueError):
            read_snapshot({**SETTINGS, "artifact_ids": ["other"]}, Fake())
        with self.assertRaises(ValueError):
            read_snapshot({**SETTINGS, "repository": "other/repo"}, Fake())

    def test_canonical_and_size_limits(self):
        fake = Fake()
        fake.queue += b" "
        with self.assertRaises(ValueError):
            read_snapshot(SETTINGS, fake)
        fake = Fake()
        fake.record = b"x" * (64 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "byte limit"):
            read_snapshot(SETTINGS, fake)


@unittest.skipUnless(os.name == "posix", "POSIX daemon state")
class LedgerTests(unittest.TestCase):
    def test_durable_reconciliation_and_fail_closed_stale(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "state"
            ledger = SnapshotLedger(root, SETTINGS)
            try:
                self.assertEqual(poll_once(ledger, SETTINGS, 100, Fake()), "updated")
                self.assertEqual(ledger.summary(100)["last_known_flagged"], 1)
                self.assertEqual(poll_once(ledger, SETTINGS, 101, Fake()), "backoff")
                self.assertEqual(ledger.summary(400)["snapshot_status"], "stale")
                failing = Fake(commit=B, enabled=False)
                failing.final_commit = A
                self.assertEqual(poll_once(ledger, SETTINGS, 400, failing), "stale_error")
                self.assertEqual(ledger.summary(400)["last_known_flagged"], 1)
                self.assertFalse(ledger.summary(400)["execution_enabled"])
                self.assertEqual(ledger.summary(400)["commit"], A)
                self.assertEqual(poll_once(ledger, SETTINGS, 401, Fake()), "backoff")
                self.assertEqual(poll_once(ledger, SETTINGS, 460, Fake(commit=B, enabled=False)), "updated")
                self.assertEqual(ledger.summary(460)["last_known_flagged"], 0)
                self.assertEqual(ledger.summary(460)["revoked"], 1)
            finally:
                ledger.close()
            ledger = SnapshotLedger(root, SETTINGS)
            try:
                self.assertEqual(ledger.summary(461)["revoked"], 1)
                self.assertEqual(poll_once(ledger, SETTINGS, 760, Fake()), "updated")
                self.assertEqual(ledger.summary(760)["last_known_flagged"], 1)
                self.assertEqual(ledger.summary(760)["revoked"], 0)
                self.assertEqual(ledger.connection.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)
                self.assertEqual(ledger.summary(759)["snapshot_status"], "stale")
            finally:
                ledger.close()

    def test_fixture_reservation_fences_revocation_and_reflag(self):
        with tempfile.TemporaryDirectory() as temp:
            ledger = SnapshotLedger(Path(temp).resolve() / "state", SETTINGS)
            try:
                args = (JOB["job_id"], "fixture-model-v1", "1" * 64, "2" * 64)
                self.assertIsNone(ledger.claim_fixture(*args, 100))
                ledger.reconcile(A, [JOB], 100)
                first = ledger.claim_fixture(*args, 101)
                self.assertEqual(first["job"], JOB)
                self.assertEqual(first["attempt"], 1)
                self.assertIsNone(ledger.claim_fixture(*args, 102))
                self.assertTrue(ledger.heartbeat_fixture(first, 150))
                ledger.reconcile(B, [], 151)
                ledger.reconcile(A, [JOB], 152)
                self.assertFalse(ledger.heartbeat_fixture(first, 153))
                self.assertFalse(ledger.abandon_fixture(first, 153))
                self.assertIsNone(ledger.claim_fixture(*args, 153))
                second = ledger.claim_fixture(*args, 211)
                self.assertEqual(second["execution_id"], first["execution_id"])
                self.assertNotEqual(second["nonce"], first["nonce"])
                self.assertEqual(second["attempt"], 2)
                self.assertFalse(ledger.abandon_fixture(first, 212))
                self.assertTrue(ledger.abandon_fixture(second, 212))
                self.assertIsNone(ledger.claim_fixture(*args, 300))
                revised = ledger.claim_fixture(JOB["job_id"], "fixture-model-v1",
                                               "3" * 64, "2" * 64, 300)
                self.assertNotEqual(revised["execution_id"], first["execution_id"])
                ledger.stale(301)
                self.assertFalse(ledger.heartbeat_fixture(revised, 302))
            finally:
                ledger.close()

    def test_local_schedule_defers_without_mutating_reservations(self):
        start = int(datetime(2027, 1, 4, tzinfo=timezone.utc).timestamp())
        schedule = {"timezone": "UTC", "windows": [
            {"days": ["mon"], "start": "00:01", "end": "00:02"},
            {"days": ["mon"], "start": "00:03", "end": "00:04"},
        ]}
        args = (JOB["job_id"], "fixture-model-v1", "1" * 64, "2" * 64)
        with tempfile.TemporaryDirectory() as temp:
            ledger = SnapshotLedger(Path(temp).resolve() / "state", SETTINGS,
                                    schedule=schedule)
            try:
                ledger.reconcile(A, [JOB], start)
                self.assertIsNone(ledger.claim_fixture(*args, start))
                self.assertIsNone(ledger.claim_fixture(*args, start, operator_override=True))
                self.assertEqual(ledger.connection.execute(
                    "SELECT COUNT(*) FROM execution_leases").fetchone()[0], 0)
                self.assertEqual(ledger.summary(start)["last_known_flagged"], 1)
                first = ledger.claim_fixture(*args, start + 60)
                self.assertEqual(first["attempt"], 1)
                self.assertIsNone(ledger.claim_fixture(*args, start + 61))
                previous = ledger.connection.execute("SELECT * FROM execution_leases").fetchall()
                self.assertIsNone(ledger.claim_fixture(*args, start + 120))
                self.assertEqual(ledger.connection.execute(
                    "SELECT * FROM execution_leases").fetchall(), previous)
                self.assertTrue(ledger.heartbeat_fixture(first, start + 120))
                self.assertTrue(ledger.abandon_fixture(first, start + 121))
                previous = ledger.connection.execute("SELECT * FROM execution_leases").fetchall()
                self.assertIsNone(ledger.claim_fixture(*args, start + 179))
                self.assertEqual(ledger.connection.execute(
                    "SELECT * FROM execution_leases").fetchall(), previous)
                self.assertIsNone(ledger.claim_fixture(*args, start + 180))
                second = ledger.claim_fixture(*args, start + 181)
                self.assertEqual(second["attempt"], 2)
                self.assertEqual(second["execution_id"], first["execution_id"])
                self.assertNotEqual(second["nonce"], first["nonce"])
                self.assertIsNone(ledger.claim_fixture(*args, start + 182))
                previous = ledger.connection.execute("SELECT * FROM execution_leases").fetchall()
                self.assertIsNone(ledger.claim_fixture(*args, start + 280))
                self.assertEqual(ledger.connection.execute(
                    "SELECT * FROM execution_leases").fetchall(), previous)
                ledger.reconcile(B, [], start + 281)
                self.assertFalse(ledger.heartbeat_fixture(second, start + 282))
            finally:
                ledger.close()

    def test_local_override_preserves_fences_and_restart_identity(self):
        start = int(datetime(2027, 1, 4, tzinfo=timezone.utc).timestamp())
        schedule = {"timezone": "UTC", "allow_operator_override": True,
                    "windows": [{"days": ["mon"], "start": "10:00", "end": "11:00"}]}
        args = (JOB["job_id"], "fixture-model-v1", "1" * 64, "2" * 64)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "state"
            with self.assertRaises(ValueError):
                SnapshotLedger(root, SETTINGS, schedule={"windows": []})
            self.assertFalse(root.exists())
            ledger = SnapshotLedger(root, SETTINGS, schedule=schedule)
            try:
                self.assertIsNone(ledger.claim_fixture(*args, start, operator_override=True))
                ledger.reconcile(A, [JOB], start)
                with self.assertRaises(ValueError):
                    ledger.claim_fixture(*args, start, operator_override="yes")
                with self.assertRaises(ValueError):
                    ledger.claim_fixture(*args, 10**30)
                with self.assertRaises(ValueError):
                    ledger.claim_fixture(*args, float(start))
                self.assertIsNone(ledger.claim_fixture(*args, start))
                first = ledger.claim_fixture(*args, start, operator_override=True)
                self.assertEqual(first["attempt"], 1)
                self.assertIsNone(ledger.claim_fixture(*args, start, operator_override=True))
                ledger.reconcile(B, [], start + 1)
                self.assertFalse(ledger.heartbeat_fixture(first, start + 1))
                self.assertIsNone(ledger.claim_fixture(*args, start + 1, operator_override=True))
                ledger.reconcile(A, [JOB], start + 2)
                self.assertIsNone(ledger.claim_fixture(*args, start + 60, operator_override=True))
                retry = ledger.claim_fixture(*args, start + 61, operator_override=True)
                self.assertEqual(retry["attempt"], 2)
                self.assertEqual(retry["execution_id"], first["execution_id"])
                self.assertTrue(ledger.abandon_fixture(retry, start + 62))
            finally:
                ledger.close()
            ledger = SnapshotLedger(root, SETTINGS)  # A new local preference is not a new job.
            try:
                self.assertIsNone(ledger.claim_fixture(*args, start + 200))
                revised = ledger.claim_fixture(JOB["job_id"], "fixture-model-v1",
                                               "3" * 64, "2" * 64, start + 200)
                self.assertEqual(revised["attempt"], 1)
                ledger.stale(start + 201)
                self.assertFalse(ledger.heartbeat_fixture(revised, start + 202))
            finally:
                ledger.close()

    def test_fixture_reservation_timeout_and_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "state"
            args = (JOB["job_id"], "fixture-model-v1", "1" * 64, "2" * 64)
            ledger = SnapshotLedger(root, SETTINGS)
            ledger.reconcile(A, [JOB], 100)
            first = ledger.claim_fixture(*args, 100)
            ledger.close()
            ledger = SnapshotLedger(root, SETTINGS)
            try:
                self.assertFalse(ledger.heartbeat_fixture(first, 191))
                second = ledger.claim_fixture(*args, 251)
                self.assertEqual(second["attempt"], 2)
                self.assertFalse(ledger.heartbeat_fixture(second, 250))
                revised = ledger.claim_fixture(JOB["job_id"], "fixture-model-v2",
                                               "1" * 64, "2" * 64, 260)
                ledger.reconcile(B, [JOB], 401)
                self.assertFalse(ledger.heartbeat_fixture(revised, 402))
                self.assertFalse(ledger.abandon_fixture(first, 402))
            finally:
                ledger.close()

    def test_fixture_reservation_absolute_deadline(self):
        with tempfile.TemporaryDirectory() as temp:
            ledger = SnapshotLedger(Path(temp).resolve() / "state", SETTINGS)
            try:
                ledger.reconcile(A, [JOB], 100)
                lease = ledger.claim_fixture(JOB["job_id"], "fixture-model-v1",
                                             "1" * 64, "2" * 64, 100)
                for now in range(160, 3700, 60):
                    if (now - 100) % 240 == 0:
                        ledger.reconcile(A, [JOB], now)
                    self.assertTrue(ledger.heartbeat_fixture(lease, now))
                ledger.reconcile(A, [JOB], 3700)
                self.assertFalse(ledger.heartbeat_fixture(lease, 3700))
            finally:
                ledger.close()

    def test_refresh_owner_heartbeats_and_observes_revocation(self):
        with tempfile.TemporaryDirectory() as temp:
            ledger = SnapshotLedger(Path(temp).resolve() / "state", SETTINGS)
            release = threading.Event()
            entered = threading.Event()
            owner_thread = threading.get_ident()
            fake = Fake(commit=B, enabled=False)

            def blocked(url, maximum, deadline):
                self.assertNotEqual(threading.get_ident(), owner_thread)
                entered.set()
                if not release.wait(5):
                    raise TimeoutError()
                return fake(url, maximum, deadline)

            refresh = SnapshotRefresh(ledger, SETTINGS, blocked)
            try:
                ledger.reconcile(A, [JOB], 100)
                lease = ledger.claim_fixture(JOB["job_id"], "fixture-model-v1",
                                             "1" * 64, "2" * 64, 160)
                self.assertTrue(refresh.checkpoint(lease, 190))
                self.assertTrue(entered.wait(5))
                worker = refresh.worker
                self.assertTrue(refresh.checkpoint(lease, 250))
                self.assertIs(refresh.worker, worker)
                self.assertEqual(ledger.summary(250)["commit"], A)
                release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertFalse(refresh.checkpoint(lease, 260))
                self.assertEqual(ledger.summary(260)["commit"], B)
                self.assertEqual(ledger.meta("checked_at"), "190")
                self.assertEqual(ledger.summary(260)["revoked"], 1)
                self.assertIsNone(ledger.fixture_receipt(lease["execution_id"]))
            finally:
                release.set()
                if refresh.worker:
                    refresh.worker.join(5)
                ledger.close()

    def test_refresh_discards_late_result_and_keeps_one_slot(self):
        with tempfile.TemporaryDirectory() as temp:
            ledger = SnapshotLedger(Path(temp).resolve() / "state", SETTINGS)
            release = threading.Event()
            entered = threading.Event()
            ticks = [0]
            fake = Fake(commit=B)

            def blocked(url, maximum, deadline):
                entered.set()
                if not release.wait(5):
                    raise TimeoutError()
                return fake(url, maximum, deadline)

            refresh = SnapshotRefresh(ledger, SETTINGS, blocked, lambda: ticks[0])
            try:
                ledger.reconcile(A, [JOB], 100)
                lease = ledger.claim_fixture(JOB["job_id"], "fixture-model-v1",
                                             "1" * 64, "2" * 64, 160)
                self.assertTrue(refresh.checkpoint(lease, 190))
                self.assertTrue(entered.wait(5))
                worker = refresh.worker
                ticks[0] = 181
                self.assertFalse(refresh.checkpoint(lease, 200))
                self.assertEqual(refresh.step(201), "stale_error")
                self.assertIs(refresh.worker, worker)
                release.set()
                worker.join(5)
                self.assertFalse(worker.is_alive())
                self.assertEqual(refresh.step(202), "stale_error")
                self.assertEqual(ledger.summary(202)["commit"], A)
                self.assertEqual(ledger.summary(202)["snapshot_status"], "stale_error")
                self.assertFalse(ledger.heartbeat_fixture(lease, 203))
            finally:
                release.set()
                if refresh.worker:
                    refresh.worker.join(5)
                ledger.close()

    def test_single_process_and_reconfiguration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "state"
            ledger = SnapshotLedger(root, SETTINGS)
            try:
                with self.assertRaises(BlockingIOError):
                    SnapshotLedger(root, SETTINGS)
            finally:
                ledger.close()
            with self.assertRaisesRegex(ValueError, "allowlist changed"):
                SnapshotLedger(root, {**SETTINGS, "artifact_ids": ["new"]})


if __name__ == "__main__":
    unittest.main()
