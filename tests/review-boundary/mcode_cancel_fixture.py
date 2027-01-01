#!/usr/bin/env python3
"""Opt-in Linux synthetic MCode cancellation and private lease rehearsal."""
import argparse
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import mcode_host_broker_fixture as broker

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "pipeline"), str(ROOT / "dashboard")]
import review_worker
from review_daemon import SnapshotLedger, REPOSITORY
from review_queue import job_identity, POLICY_ID

# Retain the qualified guest boundary, cold provider selection and first
# structured invocation; omit the second malformed-output and socket tests.
FIRST_EXEC_END = '    print("model keys",sorted(output["model"]))\n'
assert broker.INNER.count(FIRST_EXEC_END) == 1
INNER = broker.INNER.split(FIRST_EXEC_END)[0] + FIRST_EXEC_END + '''
    print("SYNTHETIC_COMPLETE", flush=True)
finally:
    server.shutdown()
'''
# Leave the fully submitted socket stalled beyond the supervisor's deadline.
assert INNER.count('sock.settimeout(4)') == 1
INNER = INNER.replace('sock.settimeout(4)', 'sock.settimeout(25)')

def guest_command(root, directory):
    pointer = root / "current"
    assert pointer.stat().st_size <= 128
    release = pointer.read_text().strip()
    assert release == "0.9.3" and re.fullmatch(r"[A-Za-z0-9._-]+", release)
    target = root / "releases" / release
    assert target.resolve(strict=True) == target
    install = "/opt/mcode-install"
    return ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--tmpfs", "/scratch", "--dir", "/work", "--dir", "/opt", "--dir", install,
            "--dir", install + "/bin", "--dir", install + "/releases",
            "--ro-bind", str(root / "bin" / "mcode"), install + "/bin/mcode",
            "--ro-bind", str(pointer), install + "/current",
            "--ro-bind", str(target), install + "/releases/" + release,
            "--dir", "/scratch/home", "--dir", "/scratch/data",
            "--setenv", "HOME", "/scratch/home", "--setenv", "MINIMAX_DATA_DIR", "/scratch/data",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "MCODE_OFFLINE", "1",
            "--setenv", "MCODE_DISABLE_TELEMETRY", "1", "--setenv", "DO_NOT_TRACK", "1",
            "--setenv", "LC_ALL", "C.UTF-8", "--chdir", "/work",
            "--ro-bind", str(directory), "/broker", "--", "/usr/bin/python3", "-"]


def proc_identity(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except FileNotFoundError:
        return None


def owned_tree(pid):
    seen = {}
    pending = [pid]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        identity = proc_identity(current)
        if identity is None:
            continue
        seen[current] = identity
        assert len(seen) <= 64
        try:
            tasks = list(Path(f"/proc/{current}/task").iterdir())
        except FileNotFoundError:
            continue
        assert len(tasks) <= 256
        for task in tasks:
            try:
                pending += [int(child) for child in (task / "children").read_text().split()]
            except FileNotFoundError:
                pass
            assert len(pending) <= 256
    return seen


def assert_gone(tree):
    end = time.monotonic() + 5
    while any(proc_identity(pid) == identity for pid, identity in tree.items()):
        assert time.monotonic() < end, "owned process identity remained after cancellation"
        time.sleep(0.02)


class SerialMock:
    def __init__(self, listener):
        self.listener = listener
        self.stop = threading.Event()
        self.stalled = threading.Event()
        self.closed = threading.Event()
        self.mode = "stall"
        self.events = []
        self.errors = []
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def serve(self):
        try:
            while not self.stop.is_set():
                assert len(self.events) < 18, "fixture request limit"
                try:
                    conn, _ = self.listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    status, stream, reason = broker.validate_request(broker.read_request(conn))
                    self.events.append((status, reason))
                    if status == 200 and stream is True and self.mode == "stall":
                        self.stalled.set()
                        # The sender half-closes its write side after the complete
                        # envelope. Only full HUP/ERR proves the abandoned peer.
                        poll = select.poll()
                        poll.register(conn, select.POLLHUP | select.POLLERR)
                        events = poll.poll(25000)
                        assert events and events[0][1] & (select.POLLHUP | select.POLLERR)
                        self.events.append(("closed", "stalled-stream"))
                        self.closed.set()
                        continue
                    answer = broker.model_reply(stream, False) if status == 200 else broker.reply(status)
                    conn.settimeout(1)
                    conn.sendall(answer)
        except BaseException as exc:
            self.errors.append(type(exc).__name__)

    def reset(self, mode):
        assert not self.errors
        self.mode = mode
        self.stalled.clear()
        self.closed.clear()

    def close(self):
        self.stop.set()
        self.thread.join(27)
        assert not self.thread.is_alive() and not self.errors, self.errors


def synthetic_job(version):
    body = {"artifact_id": "synthetic-fixture", "version": version,
            "package": "@example/fixture", "os": "linux", "cpu": "x64",
            "source_url": "https://registry.npmjs.org/@example/fixture/-/fixture-" + version + ".tgz",
            "archive_sha256": "1" * 64, "registry_integrity": "sha512-" + "A" * 86 + "==",
            "report_sha256": "2" * 64, "scanner_version": "0.1.0", "ruleset_version": "0.1.0",
            "limits_sha256": "3" * 64, "scope": "verified-tgz-all-regular-members",
            "record_sha256": "4" * 64, "review_profile_id": "synthetic-fixture",
            "requested_at": "2027-01-01T00:00:00Z", "review_policy_id": POLICY_ID}
    return {"job_id": job_identity(body), **body}


def run_case(mode, mock, command, cwd, ledger, lease, next_job):
    mock.reset("success" if mode == "recover" else "stall")
    observed = {}
    children = []
    spawned = subprocess.Popen
    accepted_at = None
    revoked = False
    started = time.monotonic()

    def launch(*args, **kwargs):
        process = spawned(*args, **kwargs)
        children.append(process)
        return process

    def checkpoint():
        nonlocal accepted_at, revoked
        now = int(time.time())
        if mock.stalled.is_set():
            if accepted_at is None:
                assert not mock.closed.is_set()
                accepted_at = time.monotonic()
                observed.update(owned_tree(children[0].pid))
                assert len(observed) >= 3
            if mode == "revoke" and time.monotonic() - accepted_at >= 0.25 and not revoked:
                assert not mock.closed.is_set()
                ledger.reconcile("b" * 40, [next_job], now)
                revoked = True
        return ledger.heartbeat_fixture(lease, now)

    value = None
    error = None
    try:
        with patch.object(review_worker.subprocess, "Popen", side_effect=launch):
            value = review_worker.bounded_process(
                command, INNER.encode(), cwd, timeout=12 if mode == "deadline" else 30,
                max_output=16384, checkpoint=checkpoint)
    except ValueError as exc:
        error = str(exc)

    assert len(children) == 1 and children[0].poll() is not None
    if mode == "recover":
        assert error is None and value is not None and b"SYNTHETIC_COMPLETE" in value
        assert not mock.stalled.is_set()
        assert ledger.abandon_fixture(lease, int(time.time()))
        print("PASS clean installed MCode recovery, synthetic output only")
        return
    assert accepted_at is not None and value is None
    assert mock.closed.wait(5), "stalled broker slot did not close"
    assert_gone(observed)
    now = int(time.time())
    assert ledger.fixture_receipt(lease["execution_id"]) is None
    if mode == "revoke":
        assert revoked and error == "fixture reservation revoked", error
        assert not ledger.heartbeat_fixture(lease, now)
        assert not ledger.abandon_fixture(lease, now)
    else:
        assert error == "fixture harness timeout", error
        assert ledger.abandon_fixture(lease, now)
    print("PASS", mode, "owned identities", len(observed),
          "elapsed seconds", round(time.monotonic() - started, 3),
          "broker slot closed, no output or receipt accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-root", required=True, type=Path)
    args = parser.parse_args()
    root = args.install_root.resolve(strict=True)
    assert sys.platform.startswith("linux")
    with tempfile.TemporaryDirectory(prefix="spycanary-mcode-cancel-") as temp:
        directory = Path(temp)
        assert directory.stat().st_mode & 0o077 == 0
        bridge = directory / "bridge"
        bridge.mkdir(mode=0o700)
        path = bridge / "broker.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            os.chmod(path, 0o600)
            listener.listen(1)
            listener.settimeout(0.2)
            mock = SerialMock(listener)
            command = guest_command(root, bridge)
            settings = {"schema_version": 1, "repository": REPOSITORY,
                        "profiles": ["synthetic-fixture"], "artifact_ids": ["synthetic-fixture"]}
            ledger = SnapshotLedger(directory / "ledger", settings)
            try:
                jobs = [synthetic_job(f"1.0.{i}") for i in range(3)]
                ledger.reconcile("a" * 40, [jobs[0]], int(time.time()))
                for index, mode in enumerate(("revoke", "deadline", "recover")):
                    if index == 2:
                        ledger.reconcile("c" * 40, [jobs[index]], int(time.time()))
                    lease = ledger.claim_fixture(jobs[index]["job_id"], "synthetic-model",
                                                 "5" * 64, "6" * 64, int(time.time()))
                    assert lease is not None
                    run_case(mode, mock, command, directory, ledger, lease, jobs[(index+1) % 3])
                assert mock.events.count(("closed", "stalled-stream")) == 2
                assert mock.events.count((200, "stream")) == 3
                print("PASS serial broker recovery, two closed stalled streams, no external calls")
            finally:
                ledger.close()
                mock.close()
    assert not directory.exists()
    print("PASS private state removed; no model or publication activation")


if __name__ == "__main__":
    main()
