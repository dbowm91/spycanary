#!/usr/bin/env python3
"""Poll and reconcile the owner-approved public review queue. No model runner."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import queue
import threading
import sqlite3
import stat
import sys
import time
import tempfile
import uuid
try:
    import fcntl
except ImportError:
    fcntl = None
from urllib.parse import quote
from urllib.request import Request, build_opener, ProxyHandler

from audit_allowlist import NoRedirect
from build import require, sha, token
from discover_npm import VERSION, canonical
from public_audit import MAX_RECORD_BYTES
from review_queue import (JOB_FIELDS, MAX_JOBS, MAX_QUEUE_BYTES, POLICY_ID, build_job,
                          encode_queue, exact_fields)
from review_schedule import ReviewSchedule, ScheduleError
from review_worker import (config, private_root, MAX_LEDGER_JOBS, prepare_fixture,
                           FAKE_ADAPTER, MAX_PACKET, MAX_RESULT)

REPOSITORY = "dbowm91/spycanary"
REF_URL = "https://api.github.com/repos/" + REPOSITORY + "/git/ref/heads/main"
RAW_ROOT = "https://raw.githubusercontent.com/" + REPOSITORY + "/"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
POLL_SECONDS = 300
REFRESH_LEAD_SECONDS = 210
MAX_POLICY_BYTES = 64 * 1024
SNAPSHOT_SECONDS = 180
LEASE_SECONDS = 90
MAX_RUN_SECONDS = 3600
MAX_ATTEMPTS = 2
MAX_EXECUTIONS = 5000


def commit_sha(value):
    require(isinstance(value, str) and COMMIT.fullmatch(value), "invalid commit SHA")
    return value


def get_bytes(url, maximum, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "snapshot deadline")
    request = Request(url, headers={"User-Agent": "SpyCanary-review-daemon",
                                    "Accept": "application/json", "Cache-Control": "no-cache"})
    # Fixed HTTPS endpoints, no redirects, no implicit proxy credentials.
    with build_opener(ProxyHandler({}), NoRedirect()).open(
            request, timeout=min(20, remaining)) as src:
        data = bytearray()
        while True:
            require(time.monotonic() < deadline, "snapshot deadline")
            chunk = src.read1(min(65536, maximum + 1 - len(data)))
            require(time.monotonic() < deadline, "snapshot deadline")
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            require(len(data) <= maximum, "snapshot response size limit")


def read_snapshot(settings, fetcher=get_bytes):
    require(settings["repository"] == REPOSITORY, "unexpected daemon repository")
    profiles = set(settings["profiles"])
    artifacts = set(settings["artifact_ids"])
    deadline = time.monotonic() + SNAPSHOT_SECONDS

    def fetch(url, maximum):
        require(time.monotonic() < deadline, "snapshot deadline")
        raw = fetcher(url, maximum, deadline)
        require(isinstance(raw, bytes) and len(raw) <= maximum, "snapshot byte limit")
        return raw

    def read_head():
        ref = json.loads(fetch(REF_URL, MAX_POLICY_BYTES))
        require(isinstance(ref, dict) and ref.get("ref") == "refs/heads/main",
                "unexpected repository ref")
        obj = ref["object"]
        require(isinstance(obj, dict) and obj.get("type") == "commit", "not a commit ref")
        return commit_sha(obj["sha"])

    commit = read_head()
    root = RAW_ROOT + commit + "/"
    raw_queue = fetch(root + "docs/api/v1/review-jobs.json", MAX_QUEUE_BYTES)
    queue = json.loads(raw_queue)
    exact_fields(queue, ("schema_version", "policy_id", "jobs"))
    require(type(queue["schema_version"]) is int and queue["schema_version"] == 1
            and queue["policy_id"] == POLICY_ID, "unsupported queue")
    jobs = queue["jobs"]
    require(isinstance(jobs, list) and len(jobs) <= MAX_JOBS, "queue job limit")

    policy = json.loads(fetch(root + "pipeline/review-policy.json", MAX_POLICY_BYTES))
    exact_fields(policy, ("schema_version", "enabled", "review_profile_id", "artifact_ids", "records"))
    require(type(policy["schema_version"]) is int and policy["schema_version"] == 1
            and type(policy["enabled"]) is bool, "unsupported policy")
    profile = token(policy["review_profile_id"])
    ids = policy["artifact_ids"]
    require(isinstance(ids, list) and len(ids) <= 20, "invalid policy artifact list")
    ids = [token(row) for row in ids]
    require(len(set(ids)) == len(ids), "duplicate policy artifact")
    selections = policy["records"]
    require(isinstance(selections, list) and len(selections) <= MAX_JOBS
            and (not policy["enabled"] or selections), "invalid selected records")

    def record_name(artifact, version):
        token(artifact)
        require(isinstance(version, str) and len(version) <= 96
                and VERSION.fullmatch(version), "invalid version")
        return artifact + "--" + version + ".json"

    chosen = {}
    for row in selections:
        exact_fields(row, ("artifact_id", "version", "record_sha256"))
        name = record_name(row["artifact_id"], row["version"])
        require(row["artifact_id"] in ids and name not in chosen, "invalid policy selection")
        chosen[name] = sha(row["record_sha256"])

    require(len(jobs) == (len(chosen) if policy["enabled"] else 0), "queue and policy disagree")
    seen = set()
    validated = []
    for job in jobs:
        exact_fields(job, (*JOB_FIELDS, "record_sha256", "review_profile_id",
                           "requested_at", "review_policy_id", "job_id"))
        name = record_name(job["artifact_id"], job["version"])
        require(job["artifact_id"] in artifacts and profile in profiles,
                "unapproved local artifact or profile")
        require(name not in seen and name in chosen and sha(job["record_sha256"]) == chosen[name]
                and job["review_profile_id"] == profile, "queue selection mismatch")
        seen.add(name)
        record_raw = fetch(root + "docs/data/records/" + quote(name, safe=""), MAX_RECORD_BYTES)
        require(hashlib.sha256(record_raw).hexdigest() == chosen[name], "record digest mismatch")
        record = json.loads(record_raw)
        require(isinstance(record, dict) and type(record.get("schema_version")) is int,
                "invalid record schema")
        expected = build_job(record, record_raw, profile)
        require(canonical(job) == canonical(expected), "job or record provenance mismatch")
        validated.append(expected)
    require(raw_queue == encode_queue(validated), "queue is not canonical or sorted")
    require(read_head() == commit, "main moved during snapshot; retry")
    return commit, validated


class SnapshotLedger:
    """Private poll-only ledger; deliberately separate from fixture execution."""
    def __init__(self, root, settings, *, schedule=None):
        # The local owner's admission preference is never read from queue records.
        self._review_schedule = ReviewSchedule.parse(schedule)
        require(os.name == "posix" and fcntl is not None, "local daemon requires POSIX state handling")
        require(settings["repository"] == REPOSITORY, "unexpected daemon repository")
        root = private_root(root)
        self.root = root
        db = root / "snapshot.sqlite3"
        if not db.exists():
            try:
                fd = os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        require(db.is_file() and not db.is_symlink() and db.stat().st_mode & 0o077 == 0,
                "invalid snapshot database")
        lock = root / "snapshot.lock"
        self.lock = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(self.lock)
            require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o077 == 0, "invalid snapshot lock")
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.connection = sqlite3.connect(db, timeout=5, isolation_level=None)
        except BaseException:
            os.close(self.lock)
            raise
        try:
            self.initialize(settings)
        except BaseException:
            self.close()
            raise

    def initialize(self, settings):
        self.connection.executescript("""
          CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, body BLOB NOT NULL, active INTEGER NOT NULL CHECK(active IN (0, 1))
          );
          CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS fixture_receipts (
            id TEXT PRIMARY KEY, receipt BLOB NOT NULL, packet BLOB NOT NULL,
            result BLOB NOT NULL, validation BLOB NOT NULL
          );
          CREATE TABLE IF NOT EXISTS execution_leases (
            id TEXT PRIMARY KEY, job_id TEXT NOT NULL, contract BLOB NOT NULL,
            attempts INTEGER NOT NULL, next_at INTEGER NOT NULL,
            nonce TEXT, lease_until INTEGER, deadline INTEGER, observed_at INTEGER
          );
        """)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            identity = hashlib.sha256(canonical({
                "repository": settings["repository"], "profiles": sorted(settings["profiles"]),
                "artifact_ids": sorted(settings["artifact_ids"])})).hexdigest()
            current = self.meta("identity")
            require(not current or current == identity, "daemon allowlist changed; use new state")
            self.set_meta("identity", identity)
            self.connection.execute("COMMIT")
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise

    def close(self):
        try:
            self.connection.close()
        finally:
            os.close(self.lock)

    def meta(self, key, default=""):
        row = self.connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        self.connection.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))

    def reconcile(self, commit, jobs, now, checked_at=None):
        commit_sha(commit)
        if checked_at is None:
            checked_at = now
        else:
            require(checked_at <= now < checked_at + POLL_SECONDS,
                    "invalid snapshot observation time")
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            self.expire_leases(now)
            total = db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            db.execute("UPDATE jobs SET active=0 WHERE active=1")
            for job in jobs:
                jid = sha(job["job_id"])
                raw = canonical(job)
                old = db.execute("SELECT body FROM jobs WHERE id=?", (jid,)).fetchone()
                if old:
                    require(old[0] == raw, "immutable job body conflict")
                    db.execute("UPDATE jobs SET active=1 WHERE id=?", (jid,))
                else:
                    require(total < MAX_LEDGER_JOBS, "local snapshot history limit")
                    db.execute("INSERT INTO jobs VALUES (?,?,1)", (jid, raw))
                    total += 1
            db.execute("""UPDATE execution_leases SET nonce=NULL, lease_until=NULL, deadline=NULL,
                       observed_at=NULL, next_at=? WHERE nonce IS NOT NULL AND job_id NOT IN
                       (SELECT id FROM jobs WHERE active=1)""", (now + 60,))
            self.set_meta("commit", commit)
            self.set_meta("status", "fresh")
            self.set_meta("checked_at", checked_at)
            self.set_meta("failures", 0)
            self.set_meta("next_poll", checked_at + POLL_SECONDS)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def stale(self, now):
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            self.expire_leases(now, force=True)
            failures = min(8, int(self.meta("failures", "0")) + 1)
            self.set_meta("status", "stale_error")
            self.set_meta("checked_at", now)
            self.set_meta("failures", failures)
            self.set_meta("next_poll", now + min(3600, 60 * 2**(failures - 1)))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def snapshot_fresh(self, now):
        checked = int(self.meta("checked_at", "-1"))
        return self.meta("status") == "fresh" and checked <= now < checked + POLL_SECONDS

    def expire_leases(self, now, force=False):
        # Called only inside a write transaction, before replacing snapshot metadata.
        self.connection.execute("""UPDATE execution_leases SET nonce=NULL, lease_until=NULL,
            deadline=NULL, observed_at=NULL, next_at=?
            WHERE nonce IS NOT NULL AND (? OR lease_until<=? OR deadline<=? OR observed_at>?)""",
            (now + 60, force or not self.snapshot_fresh(now), now, now, now))

    @staticmethod
    def execution_contract(job_id, model, prompt_sha256, skill_sha256):
        # All three revision selectors come from the local operator, not the queue.
        return {"job_id": sha(job_id), "model": token(model),
                "prompt_sha256": sha(prompt_sha256), "skill_sha256": sha(skill_sha256)}

    @property
    def has_review_windows(self):
        return bool(self._review_schedule.windows)

    def _schedule_admits(self, now, operator_override):
        require(type(operator_override) is bool, "invalid local operator override")
        if not self.has_review_windows:
            return True
        if type(now) is not int:
            raise ScheduleError("expected integer UTC clock seconds")
        try:
            instant = datetime.fromtimestamp(now, timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ScheduleError("clock instant outside supported range") from None
        return self._review_schedule.admit_at(instant, operator_override=operator_override)

    def claim_fixture(self, job_id, model, prompt_sha256, skill_sha256, now,
                      *, operator_override=False):
        """Reserve one synthetic execution identity; this does not launch a process."""
        contract = self.execution_contract(job_id, model, prompt_sha256, skill_sha256)
        if not self._schedule_admits(now, operator_override):
            return None
        raw = canonical(contract)
        execution_id = hashlib.sha256(b"spycanary-local-execution-v1\0" + raw).hexdigest()
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            self.expire_leases(now)
            job = db.execute("SELECT body FROM jobs WHERE id=? AND active=1", (job_id,)).fetchone()
            if db.execute("SELECT 1 FROM fixture_receipts WHERE id=?", (execution_id,)).fetchone():
                db.execute("COMMIT")
                return None
            if not self.snapshot_fresh(now) or not job or db.execute(
                    "SELECT 1 FROM execution_leases WHERE nonce IS NOT NULL").fetchone():
                db.execute("COMMIT")
                return None
            prior = db.execute("SELECT contract,attempts,next_at FROM execution_leases WHERE id=?",
                               (execution_id,)).fetchone()
            if prior:
                require(prior[0] == raw, "immutable execution contract conflict")
                if prior[1] >= MAX_ATTEMPTS or prior[2] > now:
                    db.execute("COMMIT")
                    return None
                attempt = prior[1] + 1
            else:
                require(db.execute("SELECT COUNT(*) FROM execution_leases").fetchone()[0]
                        < MAX_EXECUTIONS, "execution ledger limit")
                db.execute("INSERT INTO execution_leases VALUES(?,?,?,?,?,?,?,?,?)",
                           (execution_id, job_id, raw, 0, 0, None, None, None, None))
                attempt = 1
            nonce = uuid.uuid4().hex
            db.execute("""UPDATE execution_leases SET attempts=?,nonce=?,lease_until=?,
                       deadline=?,observed_at=? WHERE id=?""",
                       (attempt, nonce, now + LEASE_SECONDS, now + MAX_RUN_SECONDS, now, execution_id))
            db.execute("COMMIT")
            return {"execution_id": execution_id, "nonce": nonce, "contract": contract,
                    "job": json.loads(job[0]), "attempt": attempt}
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def heartbeat_fixture(self, lease, now):
        """A stale, timed-out or revoked lease cannot be renewed."""
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            self.expire_leases(now)
            cursor = db.execute("""UPDATE execution_leases
                SET observed_at=?,lease_until=MIN(deadline,?)
                WHERE id=? AND nonce=? AND contract=? AND job_id IN
                (SELECT id FROM jobs WHERE active=1)""",
                (now, now + LEASE_SECONDS, lease["execution_id"], lease["nonce"],
                 canonical(lease["contract"])))
            db.execute("COMMIT")
            return cursor.rowcount == 1
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def abandon_fixture(self, lease, now):
        """Release a still-current reservation with bounded retry; no result is accepted."""
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            self.expire_leases(now)
            cursor = db.execute("""UPDATE execution_leases
                SET nonce=NULL,lease_until=NULL,deadline=NULL,observed_at=NULL,next_at=?
                WHERE id=? AND nonce=? AND contract=?""",
                (now + 60, lease["execution_id"], lease["nonce"], canonical(lease["contract"])))
            db.execute("COMMIT")
            return cursor.rowcount == 1
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def _current_fixture(self, lease, now):
        # Caller owns the write transaction. Compare the full reservation, not just its ID.
        self.expire_leases(now)
        return self.connection.execute("""SELECT jobs.body FROM execution_leases
            JOIN jobs ON jobs.id=execution_leases.job_id
            WHERE execution_leases.id=? AND nonce=? AND contract=? AND attempts=?
            AND jobs.active=1 AND jobs.body=?""",
            (lease["execution_id"], lease["nonce"], canonical(lease["contract"]),
             lease["attempt"], canonical(lease["job"]))).fetchone() is not None

    def complete_fixture(self, lease, archive, scanner, now=None, *, checkpoint=None,
                         clock=None):
        """Reproduce and validate the fixed offline fixture; atomically retain private bytes."""
        clock = clock if clock is not None else (time.time if now is None else lambda: now)
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            current = self._current_fixture(lease, int(clock()))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        if not current:
            return False
        job = lease["job"]
        with tempfile.TemporaryDirectory(prefix="snapshot-fixture-", dir=self.root) as temp:
            if checkpoint is None:
                prepared, validated = prepare_fixture(job, archive, scanner.resolve(strict=True), Path(temp))
            else:
                prepared, validated = prepare_fixture(
                    job, archive, scanner.resolve(strict=True), Path(temp),
                    scanner_checkpoint=checkpoint, archive_checkpoint=checkpoint)
            packet = (prepared / "packet.json").read_bytes()
            result = (prepared / "result.json").read_bytes()
            validation = (prepared / "validation.json").read_bytes()
            require(len(packet) <= MAX_PACKET and len(result) <= MAX_RESULT
                    and len(validation) <= MAX_RESULT, "fixture receipt limit")
            require(validated["report_sha256"] == job["report_sha256"]
                    and validated["human_review_required"] is True, "fixture validation identity mismatch")
            packet_id = sha(json.loads(packet)["packet_sha256"])
            receipt = canonical({
                "schema_version": 1, "execution_id": lease["execution_id"],
                "nonce": lease["nonce"], "attempt": lease["attempt"],
                "contract": lease["contract"], "archive_sha256": job["archive_sha256"],
                "report_sha256": job["report_sha256"], "packet_sha256": packet_id,
                "result_sha256": sha(validated["result_sha256"]),
                "packet_bytes_sha256": hashlib.sha256(packet).hexdigest(),
                "result_bytes_sha256": hashlib.sha256(result).hexdigest(),
                "validation_bytes_sha256": hashlib.sha256(validation).hexdigest(),
                "adapter": FAKE_ADAPTER, "mode": "synthetic_fixture",
                "publication": False, "human_review_required": True
            })
            if checkpoint is not None and not checkpoint(final=True):
                return False
            db.execute("BEGIN IMMEDIATE")
            try:
                if not self._current_fixture(lease, int(clock())):
                    db.execute("COMMIT")
                    return False
                db.execute("INSERT INTO fixture_receipts VALUES(?,?,?,?,?)",
                           (lease["execution_id"], receipt, packet, result, validation))
                db.execute("""UPDATE execution_leases SET nonce=NULL, lease_until=NULL,
                    deadline=NULL, observed_at=NULL WHERE id=?""", (lease["execution_id"],))
                db.execute("COMMIT")
                return True
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def fixture_receipt(self, execution_id):
        row = self.connection.execute("SELECT receipt FROM fixture_receipts WHERE id=?",
                                      (sha(execution_id),)).fetchone()
        return json.loads(row[0]) if row else None

    def summary(self, now):
        active = self.connection.execute("SELECT COUNT(*) FROM jobs WHERE active=1").fetchone()[0]
        total = self.connection.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
        status = self.meta("status", "unchecked")
        checked = int(self.meta("checked_at", "-1"))
        if status == "fresh" and (now < checked or now >= checked + POLL_SECONDS):
            status = "stale"
        return {"snapshot_status": status, "commit": self.meta("commit") or None,
                "last_known_flagged": active, "revoked": total - active,
                "execution_enabled": False, "publication": False}


class SnapshotRefresh:
    """Owner-thread refresh seam; one outstanding fetch, no off-owner database use."""
    def __init__(self, ledger, settings, fetcher=get_bytes, monotonic=time.monotonic):
        self.ledger = ledger
        self.settings = json.loads(canonical(settings))
        self.fetcher = fetcher
        self.monotonic = monotonic
        self.worker = None
        self.result = queue.Queue(maxsize=1)
        self.started = None
        self.deadline = None
        self.discard = False
        self.last_now = None

    def _fetch(self):
        try:
            result = read_snapshot(self.settings, self.fetcher)
        except Exception:
            result = None
        self.result.put_nowait(result)

    def step(self, now):
        """Never waits for the network. Consume a completed snapshot or start one."""
        backwards = self.last_now is not None and now < self.last_now
        self.last_now = now
        if self.worker is not None:
            if not self.discard and (backwards or now < self.started
                                     or self.monotonic() >= self.deadline):
                self.discard = True
                self.ledger.stale(now)
            if self.worker.is_alive():
                return "stale_error" if self.discard else "pending"
            self.worker.join(0)
            self.worker = None
            result = self.result.get_nowait()
            if self.discard:
                return "stale_error"
            if result is None:
                self.ledger.stale(now)
                return "stale_error"
            try:
                commit, jobs = result
                # Do not extend the snapshot's freshness by network latency.
                self.ledger.reconcile(commit, jobs, now, checked_at=self.started)
                return "updated"
            except (ValueError, OSError, TypeError, KeyError, sqlite3.Error, RecursionError):
                self.ledger.stale(now)
                return "stale_error"

        checked = int(self.ledger.meta("checked_at", "-1"))
        due = int(self.ledger.meta("next_poll", "0"))
        if self.ledger.snapshot_fresh(now):
            due = min(due, checked + POLL_SECONDS - REFRESH_LEAD_SECONDS)
        if not backwards and checked <= now < due:
            return "idle"
        self.started = now
        self.deadline = self.monotonic() + SNAPSHOT_SECONDS
        self.discard = False
        # Daemon thread performs trusted bounded fetch only. If a system call
        # stalls, retain this one outstanding slot and fail closed.
        worker = threading.Thread(target=self._fetch, daemon=True)
        try:
            worker.start()
        except RuntimeError:
            self.ledger.stale(now)
            return "stale_error"
        self.worker = worker
        return "pending"

    def checkpoint(self, lease, now, *, final=False):
        """Drive refresh and renew only the current reservation on the owner."""
        status = self.step(now)
        current = self.ledger.heartbeat_fixture(lease, now)
        # Never accept output while an already-due refresh remains unresolved.
        return current and (not final or status in ("idle", "updated"))


def run_supervised_fixture(refresh, job_id, model, prompt_sha256, skill_sha256,
                           archive, scanner, clock=time.time, *, operator_override=False):
    """Run one explicit synthetic fixture on the ledger owner thread.

    The refresh object must survive retries so stalled fetches retain their slot.
    No execution is added to the poll-only daemon entry point.
    """
    ledger = refresh.ledger
    now = int(clock())
    refresh.step(now)
    if ledger.has_review_windows:
        sampled = int(clock())
        if sampled < now:
            return False
        now = sampled
    lease = ledger.claim_fixture(job_id, model, prompt_sha256, skill_sha256, now,
                                 operator_override=operator_override)
    if lease is None:
        return False
    accepted = False
    lost = False

    def checkpoint(final=False):
        nonlocal lost
        if lost:
            return False
        lost = not refresh.checkpoint(lease, int(clock()), final=final)
        return not lost

    try:
        if checkpoint():
            accepted = ledger.complete_fixture(lease, archive, scanner,
                                               checkpoint=checkpoint, clock=clock)
        return accepted
    except ValueError:
        if not lost:
            raise
        return False
    finally:
        if not accepted:
            ledger.abandon_fixture(lease, int(clock()))


def poll_once(ledger, settings, now, fetcher=get_bytes):
    if now < int(ledger.meta("next_poll", "0")) and now >= int(ledger.meta("checked_at", "0")):
        return "backoff"
    try:
        commit, jobs = read_snapshot(settings, fetcher)
        ledger.reconcile(commit, jobs, now)
        return "updated"
    except (ValueError, OSError, TypeError, KeyError, sqlite3.Error, RecursionError):
        ledger.stale(now)
        return "stale_error"


def main():
    parser = argparse.ArgumentParser(description="Poll-only local review snapshot daemon")
    parser.add_argument("worker_config", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--once", action="store_true", help="poll once, then exit")
    args = parser.parse_args()
    os.umask(0o077)
    settings = config(args.worker_config)
    ledger = SnapshotLedger(args.state, settings)
    try:
        while True:
            state = poll_once(ledger, settings, int(time.time()))
            if state != "backoff" or args.once:
                print(json.dumps(ledger.summary(int(time.time())), sort_keys=True), flush=True)
            if args.once:
                return 1 if state == "stale_error" or ledger.summary(int(time.time()))["snapshot_status"] != "fresh" else 0
            # Re-evaluate at most once per minute to handle wall-clock changes.
            time.sleep(max(1, min(60, int(ledger.meta("next_poll")) - int(time.time()))))
    except KeyboardInterrupt:
        return 0
    finally:
        ledger.close()


if __name__ == "__main__":
    sys.exit(main())
