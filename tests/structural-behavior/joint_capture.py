"""Execute only fixed first-party fixture artifacts in independently verified CI."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path("/opt/structural")
LIMIT = 32768
TRACE_LIMIT = 256 * 1024
DEADLINE = 6
STAGE = "containment"
SYSCALLS = ",".join((
    "execve", "execveat", "clone", "clone3", "fork", "vfork",
    "open", "openat", "openat2", "read", "readv", "pread64", "preadv", "preadv2",
    "close", "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
    "sendto", "sendmsg", "sendmmsg", "write", "writev", "pwrite64", "pwritev", "pwritev2",
    "sendfile", "splice", "vmsplice", "tee", "copy_file_range", "exit", "exit_group",
))


def require(ok):
    if not ok:
        raise ValueError("fixture_refused")


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def assert_containment():
    require(os.uname().machine == "x86_64" and (os.geteuid(), os.getegid()) == (65532, 65532))
    require(set(os.listdir("/sys/class/net")) == {"lo"} and
            len(Path("/proc/net/route").read_text().splitlines()) == 1)
    status = Path("/proc/self/status").read_text()
    require(all(re.search(rf"^{key}:\s+0+$", status, re.M) for key in ("CapEff", "CapPrm", "CapBnd"))
            and re.search(r"^NoNewPrivs:\s+1$", status, re.M) and re.search(r"^Seccomp:\s+2$", status, re.M))
    require(os.statvfs(ROOT).f_flag & os.ST_RDONLY and
            not any(Path(p).exists() for p in ("/workspace", "/github", "/var/run/docker.sock")))


def execute(role, trace_parser):
    require(role in ("baseline", "candidate"))
    path = ROOT / role
    require(path.is_file() and not path.is_symlink())
    # Reserve only a disposable loopback port, never listen or accept.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind(("127.0.0.1", 24680))
        require(held.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            trace = Path(d) / "trace"
            deadline = time.monotonic() + DEADLINE
            proc = subprocess.Popen(
                ["/usr/bin/strace", "-f", "-q", "-yy", "-s", "0",
                 "-e", "trace=" + SYSCALLS, "-e", "signal=none", "-o", str(trace), str(path), "startup"],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=ROOT,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, close_fds=True, start_new_session=True,
            )
            try:
                remaining = deadline - time.monotonic()
                require(remaining > 0)
                code = proc.wait(timeout=remaining)
                require(time.monotonic() <= deadline and code == 0 and out.tell() == err.tell() == 0
                        and trace.is_file() and not trace.is_symlink())
                with trace.open("rb") as stream:
                    raw = stream.read(TRACE_LIMIT + 1)
                require(0 < len(raw) <= TRACE_LIMIT)
                observed = trace_parser(raw, role)
                return {**observed, "trace_sha256": hashlib.sha256(raw).hexdigest(),
                        "exit_code": code, "stdout_bytes": 0, "stderr_bytes": 0}
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=DEADLINE)


def main():
    global STAGE
    assert_containment()
    STAGE = "provenance"
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sys.path.insert(0, str(ROOT))
    comparator = load("joint_compare")
    trace = load("trace_fixture")
    analyzer = load("analyzer_cfg")
    capture = analyzer.capture

    files = {name: capture.digest(ROOT / name) for name in comparator.expected_files()}
    require(files == comparator.expected_files() and files["subject.c"] == comparator.SOURCE)
    require(capture.IMAGE == "sha256:" + comparator.IMAGE
            and capture.digest(ROOT / "public.marker") == hashlib.sha256(b"P").hexdigest()
            and capture.digest(ROOT / "private.marker") == hashlib.sha256(b"Q").hexdigest())
    require(capture.run_tool(["/usr/bin/objdump", "--version"]).startswith(b"GNU objdump")
            and capture.run_tool(["/usr/bin/gcc", "--version"]).startswith(b"gcc")
            and capture.run_tool(["/usr/bin/strace", "--version"]).splitlines()[0] == b"strace -- version 6.1")
    manifest = ROOT / "artifacts.sha256"
    with manifest.open("rb") as stream:
        manifest_bytes = stream.read(256)
    identities = {role: capture.digest(ROOT / role) for role in ("baseline", "candidate")}
    canonical_manifest = "".join(identities[role] + "  " + role + "\n" for role in ("baseline", "candidate")).encode("ascii")
    require(manifest_bytes == canonical_manifest and identities["baseline"] != identities["candidate"])
    collector = {"image_sha256": comparator.IMAGE, "files": files,
                 "tools": {name: capture.digest(Path(path).resolve()) for name, path in
                           (("compiler", "/usr/bin/gcc"), ("objdump", "/usr/bin/objdump"),
                            ("strace", "/usr/bin/strace"), ("python", sys.executable))},
                 "artifact_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}

    STAGE = "static"
    static = analyzer.compare(ROOT / "baseline", ROOT / "candidate")
    require(static["status"] == "complete")
    runtime = {}
    behavior = {"schema_version": 1, "source_kind": "synthetic_fixture_comparison", "policy": comparator.POLICY}
    _, _, policy_hash = comparator.policy_contract(comparator.POLICY)
    for role, version in (("baseline", "1.0"), ("candidate", "1.1")):
        STAGE = "runtime_" + role
        before = capture.digest(ROOT / role)
        require(before == identities[role] == static[role]["artifact_sha256"])
        observed = execute(role, trace.parse)
        after = capture.digest(ROOT / role)
        require(before == after)
        fixture = {"schema_version": 1, "source_kind": "synthetic_fixture",
                   "declared_subject_sha256": before, "events": observed.pop("events")}
        normalized = comparator.normalize(comparator.canonical(fixture))
        behavior[role] = {"artifact_sha256": before, "version": version,
                          "scenario_sha256": comparator.SCENARIO, "collector_sha256": comparator.digest(collector),
                          "policy_sha256": policy_hash, "coverage": {"status": "complete",
                              "channels": ["process", "file_read", "connect"], "lost_events": 0},
                          "fixture": fixture}
        runtime[role] = {**observed, "artifact_before_sha256": before, "artifact_after_sha256": after,
                         "fixture_sha256": normalized["fixture_sha256"], "coverage": "complete"}
    STAGE = "comparison"
    doc = {"schema_version": 1, "scope": comparator.TRACE_SCOPE, "collector": collector,
           "static": static, "runtime": runtime, "behavior": behavior}
    require(comparator.compare(doc, files)["status"] == "complete")
    raw = comparator.canonical(doc)
    require(len(raw) <= LIMIT)
    print(raw.decode("ascii"))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.TimeoutExpired, KeyError, TypeError, UnicodeError) as exc:
        known = {"trace_scope_or_coverage"} | {"unclassified_" + key for key in
                 ("openat", "read", "pread64", "socket", "connect", "close", "exit_group", "other")}
        code = str(exc) if isinstance(exc, ValueError) and str(exc) in known else "fixture_refused"
        if isinstance(exc, subprocess.TimeoutExpired):
            code = "fixture_timeout"
        print(json.dumps({"status": "incomplete_or_refused", "stage": STAGE, "code": code, "possible_delta": None,
                          "observed_delta": None, "observed_open_delta": None, "observed_socket_create_delta": None,
                          "policy_deviation_delta": None, "data_transfer": "not_established"}))
        raise SystemExit(1)
