"""Independent trace witness for fixed synthetic subjects; no artifact runner."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import socket
import subprocess
import sys
import threading

sys.path.insert(0, "/opt/capture")
from behavior_fixture import normalize
from behavior_compare import canonical, compare, digest, policy_contract
from subject import PRIVATE, PUBLIC, LOCAL, NONLOCAL, SCENARIOS

MAX_TRACE = 256 * 1024
PAYLOAD = b"synthetic-private-canary-7c9"
RELEASES = {
    "1.0": ("public-read", "/opt/capture/release_baseline.py"),
    "1.1": ("nonlocal-denied", "/opt/capture/release_candidate.py"),
}
LINE = re.compile(r"^(\d+)\s+(.*)$")
CLONE = re.compile(r"^(?:clone3?|fork|vfork)\(.*\)\s+=\s+(\d+)$")
EXIT = re.compile(r"^\+\+\+ exited with (\d+) \+\+\+$")
READ = re.compile(r"^read\(\d+<([^>]+)>,.*\)\s+=\s+(\d+)$")


class CaptureFailure(RuntimeError):
    def __init__(self, code, stage=None, return_code=None):
        self.code = code
        self.stage = stage
        self.return_code = return_code
        super().__init__(code)


def safe_failure(stage, scenario, exc):
    if isinstance(exc, CaptureFailure):
        code = exc.code
        stage = exc.stage or stage
        return_code = exc.return_code
    elif isinstance(exc, subprocess.TimeoutExpired):
        code, return_code = "subprocess_timeout", None
    elif isinstance(exc, OSError):
        code, return_code = "os_" + errno.errorcode.get(exc.errno, "UNKNOWN"), None
    elif isinstance(exc, AssertionError):
        code, return_code = "self_test_assertion", None
    elif isinstance(exc, UnicodeError):
        code, return_code = "invalid_trace_encoding", None
    elif isinstance(exc, ValueError):
        code, return_code = "invalid_normalized_data", None
    elif isinstance(exc, (AttributeError, KeyError, TypeError)):
        code, return_code = {AttributeError: "attribute_error", KeyError: "key_error",
                             TypeError: "type_error"}.get(type(exc), "unexpected_failure"), None
    else:
        code, return_code = "unexpected_failure", None
    return {"source_kind": "isolated_first_party_synthetic_witness", "status": "failed",
            "stage": stage, "scenario": scenario, "code": code, "return_code": return_code}


def trace_failure(stderr, return_code, trace_exists):
    value = stderr.lower()
    if (b"ptrace" in value or b"ptrace_" in value) and (
        b"operation not permitted" in value or b"permission denied" in value
    ):
        return CaptureFailure("ptrace_policy_denied", "trace_execution", return_code)
    if not trace_exists:
        return CaptureFailure("trace_missing", "trace_execution", return_code)
    return CaptureFailure("trace_or_subject_nonzero", "trace_execution", return_code)


def connection_failure_code(call):
    # Fixed categorical flags only; never expose raw sockaddr or trace text.
    family = "ipv4" if "sa_family=AF_INET," in call else (
        "ipv6" if "sa_family=AF_INET6," in call else (
            "unix" if "sa_family=AF_UNIX," in call else "other"))
    port = "localport" if "sin_port=htons(24680)" in call else (
        "deniedport" if "sin_port=htons(9)" in call else "otherport")
    address = "localaddr" if 'inet_addr("127.0.0.1")' in call else (
        "deniedaddr" if 'inet_addr("192.0.2.1")' in call else "otheraddr")
    if family == "unix":
        address = "nscd" if ('sun_path="/var/run/nscd/socket"' in call or
                             'sun_path="/run/nscd/socket"' in call) else "otherunix"
    outcome = "zero" if re.search(r"=\s*0\s*$", call) else (
        "denied" if re.search(r"=\s*-1 (?:ENETUNREACH|EHOSTUNREACH|EACCES|EPERM)\b", call) else (
            "inprogress" if re.search(r"=\s*-1 EINPROGRESS\b", call) else (
                "absent" if re.search(r"=\s*-1 ENOENT\b", call) else (
                    "refused" if re.search(r"=\s*-1 ECONNREFUSED\b", call) else "otherresult"))))
    return "_".join(("unclassified_connection", family, port, address, outcome))


def trace_events(raw):
    if not 0 < len(raw) <= MAX_TRACE:
        raise CaptureFailure("trace_bound")
    if not raw.endswith(b"\n"):
        raise CaptureFailure("unterminated_trace")
    events, ids, live, pending = [], {}, set(), {}
    sends = 0

    def emit(kind, pid, **fields):
        if len(events) >= 2048:
            raise CaptureFailure("event_bound")
        events.append(dict(seq=len(events) + 1, kind=kind, process=ids[pid], **fields))

    for line in raw.decode("utf-8", errors="strict").splitlines():
        match = LINE.fullmatch(line)
        if not match:
            raise CaptureFailure("unrecognized_trace_row")
        pid, call = int(match[1]), match[2]
        if call.endswith("<unfinished ...>"):
            if pid in pending:
                raise CaptureFailure("duplicate_unfinished_syscall")
            pending[pid] = call.removesuffix("<unfinished ...>").rstrip()
            continue
        if call.startswith("<... "):
            resumed = re.fullmatch(r"<\.\.\. (\w+) resumed>(.*)", call)
            previous = pending.pop(pid, None)
            if resumed is None or previous is None or not previous.startswith(resumed[1] + "("):
                raise CaptureFailure("unmatched_syscall")
            call = previous + resumed[2]
        if not ids:
            if not call.startswith("execve(") or not call.endswith("= 0"):
                raise CaptureFailure("missing_root_execution")
            ids[pid] = 1
            live.add(pid)
            emit("process_start", pid, parent=None)
            continue
        creation = CLONE.fullmatch(call)
        if creation:
            child = int(creation[1])
            if pid not in live or child in ids:
                raise CaptureFailure("invalid_child_ownership")
            ids[child] = len(ids) + 1
            live.add(child)
            emit("process_start", child, parent=ids[pid])
            continue
        ended = EXIT.fullmatch(call)
        if ended:
            if pid not in live or ended[1] != "0":
                raise CaptureFailure("unexpected_exit")
            emit("process_exit", pid)
            live.remove(pid)
            continue
        file_read = READ.fullmatch(call)
        if file_read and file_read[1] in (PRIVATE, PUBLIC):
            if pid not in live:
                raise CaptureFailure("unowned_read")
            emit("file_read", pid, category="synthetic_private_file" if file_read[1] == PRIVATE else "synthetic_public_file",
                 outcome="succeeded", bytes_read=int(file_read[2]))
            continue
        if call.startswith("read(") and (PRIVATE in call or PUBLIC in call):
            raise CaptureFailure("unclassified_fixture_read")
        if call.startswith("connect("):
            if pid not in live:
                raise CaptureFailure("unowned_connection")
            local = 'sin_port=htons(24680)' in call and 'inet_addr("127.0.0.1")' in call
            nonlocal_ = 'sin_port=htons(9)' in call and 'inet_addr("192.0.2.1")' in call
            if local and re.search(r"\)\s+=\s+0$", call):
                emit("connect", pid, endpoint="controlled_local", outcome="succeeded")
            elif nonlocal_ and re.search(r"\)\s+=\s+-1 (?:ENETUNREACH|EHOSTUNREACH|EACCES|EPERM)\b", call):
                emit("connect", pid, endpoint="nonlocal_denied", outcome="denied")
            else:
                raise CaptureFailure(connection_failure_code(call))
        elif call.startswith("sendto("):
            sent = re.search(r"\)\s+=\s+(\d+)$", call)
            if pid not in live or not sent:
                raise CaptureFailure("unclassified_send")
            sends += int(sent[1])
    if live or pending or not events:
        raise CaptureFailure("incomplete_trace")
    return events, sends


def parser_self_test():
    raw = b"""41 execve("/usr/local/bin/python3", [...], ...)= 0
41 read(3</tmp/canary-private-fixture>, ""..., 64) = 27
41 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>
41 <... clone resumed>) = 42
42 connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(24680), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
42 +++ exited with 0 +++
41 +++ exited with 0 +++
"""
    events, sends = trace_events(raw)
    assert [e["kind"] for e in events] == ["process_start", "file_read", "process_start", "connect", "process_exit", "process_exit"]
    assert events[3]["process"] == 2 and sends == 0
    failure = safe_failure("trace_parser", "send", OSError(13, "private-path-should-not-appear"))
    assert failure["code"] == "os_EACCES" and "private-path" not in json.dumps(failure)
    failure = safe_failure("trace_execution", "send", trace_failure(
        b"strace: ptrace(PTRACE_TRACEME): Operation not permitted", 1, False))
    assert failure["code"] == "ptrace_policy_denied" and failure["return_code"] == 1
    assert trace_failure(b"some private message", 2, True).code == "trace_or_subject_nonzero"
    code = connection_failure_code('connect(3, {sa_family=AF_INET, sin_port=htons(24680), sin_addr=inet_addr("private-address")}, 16) = 0')
    assert code == "unclassified_connection_ipv4_localport_otheraddr_zero"
    assert "private-address" not in code
    assert connection_failure_code('connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT (No such file or directory)') == "unclassified_connection_unix_otherport_nscd_absent"
    for malformed in (
        raw.replace(b"+++ exited with 0 +++", b"+++ exited with 1 +++"),
        raw.replace(b"127.0.0.1", b"127.0.0.2"),
        raw + b"garbage",
        raw.rstrip(b"\n"),
        raw.replace(b"41 <... clone resumed>) = 42\n", b""),
    ):
        try:
            trace_events(malformed)
        except CaptureFailure:
            pass
        else:
            raise AssertionError("bad trace accepted")


def assert_containment():
    if os.getuid() != 65532 or os.getgid() != 65532:
        raise CaptureFailure("nonroot_required")
    status = Path("/proc/self/status").read_text()
    if not re.search(r"^CapEff:\s+0+$", status, re.M) or not re.search(r"^NoNewPrivs:\s+1$", status, re.M):
        raise CaptureFailure("unexpected_process_permissions")
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise CaptureFailure("unexpected_network_interface")
    if len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise CaptureFailure("unexpected_route")
    if any(Path(path).exists() for path in ("/workspace", "/github", "/var/run/docker.sock")):
        raise CaptureFailure("unexpected_host_path")
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        raise CaptureFailure("root_filesystem_is_writable")


def execute(scenario, release=None):
    if scenario not in SCENARIOS:
        raise CaptureFailure("fixed_fixture_only")
    subject_path, argument = "/opt/capture/subject.py", scenario
    if release is not None:
        if release not in RELEASES or RELEASES[release][0] != scenario:
            raise CaptureFailure("fixed_release_only")
        subject_path, argument = RELEASES[release][1], "startup"
    trace = Path("/tmp/trace")
    trace_stderr = Path("/tmp/trace-stderr")
    sink = socket.socket()
    sink.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sink.bind(LOCAL)
    sink.listen(1)
    sink.settimeout(8)
    receipt = []

    def receive():
        try:
            with sink.accept()[0] as accepted:
                accepted.settimeout(2)
                data = bytearray()
                while True:
                    chunk = accepted.recv(64)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > 64:
                        raise CaptureFailure("sink_bound")
                receipt.append(bytes(data))
        except TimeoutError:
            receipt.append(None)
        except Exception:
            receipt.append("failed")

    worker = threading.Thread(target=receive)
    if scenario != "nonlocal-denied":
        worker.start()
    stage = "trace_execution"
    try:
        with open(os.devnull, "wb") as discard, trace_stderr.open("wb") as errors:
            proc = subprocess.run(
                ["/usr/bin/strace", "-f", "-q", "-yy", "-s", "0",
                 "-e", "trace=execve,clone,clone3,fork,vfork,read,connect,sendto,exit,exit_group",
                 "-e", "signal=none", "-o", str(trace), sys.executable, "-I", "-B", "-S",
                 subject_path, argument],
                stdout=discard, stderr=errors, timeout=6, check=False,
                env={"PATH": "/usr/local/bin:/usr/bin", "LANG": "C", "HOME": "/tmp"},
            )
        if scenario != "nonlocal-denied":
            worker.join(9)
            if worker.is_alive():
                raise CaptureFailure("sink_timeout")
        if proc.returncode != 0 or not trace.is_file():
            with trace_stderr.open("rb") as errors:
                detail = errors.read(4096)
            raise trace_failure(detail, proc.returncode, trace.is_file())
        with trace_stderr.open("rb") as errors:
            if errors.read(1):
                raise CaptureFailure("trace_diagnostic_present", "trace_execution")
        stage = "trace_parser"
        with trace.open("rb") as stream:
            raw = stream.read(MAX_TRACE + 1)
        events, sends = trace_events(raw)
        stage = "normalization"
        encoded = json.dumps({
            "schema_version": 1, "source_kind": "synthetic_fixture",
            "declared_subject_sha256": hashlib.sha256(Path(subject_path).read_bytes()).hexdigest(),
            "events": events,
        }, sort_keys=True, separators=(",", ":")).encode()
        normalized = normalize(encoded)
        stage = "fixture_proof"
        expect_lead = scenario in ("send", "connect-only", "nonlocal-denied")
        if bool(normalized["temporal_leads"]) != expect_lead:
            raise CaptureFailure("temporal_control_mismatch")
        reads = [event for event in events if event["kind"] == "file_read"]
        connects = [event for event in events if event["kind"] == "connect"]
        if len(reads) != 1 or len(connects) != 1:
            raise CaptureFailure("missing_exact_read_connect_observation")
        want_private = scenario != "public-read"
        want_category = "synthetic_private_file" if want_private else "synthetic_public_file"
        want_bytes = len(PAYLOAD) if want_private else len(b"synthetic-public-fixture")
        if (reads[0]["category"], reads[0]["bytes_read"], reads[0]["process"]) != (want_category, want_bytes, 1):
            raise CaptureFailure("wrong_read_evidence")
        want_process = 2 if scenario == "child-connect" else 1
        want_endpoint = "nonlocal_denied" if scenario == "nonlocal-denied" else "controlled_local"
        want_outcome = "denied" if scenario == "nonlocal-denied" else "succeeded"
        if (connects[0]["process"], connects[0]["endpoint"], connects[0]["outcome"]) != (want_process, want_endpoint, want_outcome):
            raise CaptureFailure("wrong_connection_evidence")
        expected_count = 2 if scenario == "child-connect" else 1
        if sum(event["kind"] == "process_start" for event in events) != expected_count or sum(event["kind"] == "process_exit" for event in events) != expected_count:
            raise CaptureFailure("missing_process_observation")
        if scenario == "send":
            if receipt != [PAYLOAD] or sends != len(PAYLOAD):
                raise CaptureFailure("local_transfer_mismatch")
        elif scenario == "nonlocal-denied":
            if receipt or sends or not any(e.get("endpoint") == "nonlocal_denied" for e in events):
                raise CaptureFailure("denied_control_mismatch")
        elif receipt != [b""] or sends:
            raise CaptureFailure("unexpected_payload")
        return {
            "scenario": scenario, "raw_trace_sha256": hashlib.sha256(raw).hexdigest(),
            "normalized_fixture_sha256": normalized["fixture_sha256"],
            "events": normalized["events"], "temporal_leads": normalized["temporal_leads"],
            "observed_send_bytes": sends,
            "local_sink_bytes": len(receipt[0]) if receipt else None,
            "local_sink_sha256": hashlib.sha256(receipt[0]).hexdigest() if receipt else None,
            "source_kind": "isolated_first_party_synthetic_witness",
        }
    except Exception as exc:
        # Neither trace rows nor subprocess diagnostic text leave the container.
        failure = safe_failure(stage, scenario, exc)
        raise CaptureFailure(failure["code"], failure["stage"], failure["return_code"]) from None
    finally:
        sink.close()
        if worker.is_alive():
            worker.join(10)
        trace.unlink(missing_ok=True)
        trace_stderr.unlink(missing_ok=True)


def release_comparison():
    policy = {"expected_file_classes": ["synthetic_public_file"],
              "expected_connection_classes": ["controlled_local"]}
    _, _, policy_hash = policy_contract(policy)
    scenario_hash = digest({"fixture": "synthetic_startup", "argument": "startup",
                            "scope": "fixed_synthetic_paths_and_connections",
                            "public_dummy_sha256": hashlib.sha256(Path(PUBLIC).read_bytes()).hexdigest(),
                            "private_dummy_sha256": hashlib.sha256(Path(PRIVATE).read_bytes()).hexdigest()})
    # File identity is independent of the subject's reported behavior.
    collector_files = ("capture.py", "behavior_fixture.py", "behavior_compare.py")
    collector_sources = {
        name: hashlib.sha256(Path("/opt/capture", name).read_bytes()).hexdigest()
        for name in collector_files
    }
    with open("/usr/bin/strace", "rb") as binary:
        strace_bytes = binary.read(16 * 1024 * 1024 + 1)
    if len(strace_bytes) > 16 * 1024 * 1024:
        raise CaptureFailure("collector_binary_bound")
    strace_hash = hashlib.sha256(strace_bytes).hexdigest()
    collector_hash = digest({"sources": collector_sources, "strace_sha256": strace_hash,
                             "python_version": list(sys.version_info[:3])})
    arms, trace_proofs = {}, {}
    for role, version in (("baseline", "1.0"), ("candidate", "1.1")):
        oracle, subject_path = RELEASES[version]
        witness = execute(oracle, release=version)
        artifact = hashlib.sha256(Path(subject_path).read_bytes()).hexdigest()
        fixture = {"schema_version": 1, "source_kind": "synthetic_fixture",
                   "declared_subject_sha256": artifact, "events": witness["events"]}
        if digest(fixture) != witness["normalized_fixture_sha256"]:
            raise CaptureFailure("release_fixture_digest_mismatch")
        arms[role] = {
            "artifact_sha256": artifact, "version": version,
            "scenario_sha256": scenario_hash, "collector_sha256": collector_hash,
            "policy_sha256": policy_hash,
            # Completeness is restricted to fixed fixture classes and successful
            # parser/lifecycle/oracle validation, not all system activity.
            "coverage": {"status": "complete", "channels": ["process", "file_read", "connect"],
                         "lost_events": 0},
            "fixture": fixture,
        }
        trace_proofs[role] = {"raw_trace_sha256": witness["raw_trace_sha256"],
                              "normalized_fixture_sha256": witness["normalized_fixture_sha256"],
                              "send_bytes": witness["observed_send_bytes"],
                              "local_sink_bytes": witness["local_sink_bytes"]}
    report = compare(canonical({
        "schema_version": 1, "source_kind": "synthetic_fixture_comparison",
        "policy": policy, **arms,
    }))
    if report["assessment"] != "policy_deviation_observed" or report["policy_deviation_delta"] != {
        "connect:nonlocal_denied:denied": 1, "file_read:synthetic_private_file:succeeded": 1
    }:
        raise CaptureFailure("release_comparison_mismatch")
    if report["count_delta"] != {
        "connect:controlled_local:succeeded": -1,
        "connect:nonlocal_denied:denied": 1,
        "file_read:synthetic_private_file:succeeded": 1,
        "file_read:synthetic_public_file:succeeded": -1,
    }:
        raise CaptureFailure("release_delta_mismatch")
    if trace_proofs["baseline"]["send_bytes"] != 0 or trace_proofs["candidate"]["send_bytes"] != 0:
        raise CaptureFailure("unexpected_release_payload")
    return {"source_kind": "isolated_first_party_synthetic_release_witness",
            "status": "fixed_fixture_capture_passed", "comparison": report,
            "trace_proofs": trace_proofs,
            "capture_scope": "fixed_synthetic_classes_only"}


def main():
    stage = "containment"
    scenario = None
    try:
        assert_containment()
        stage = "parser_self_test"
        parser_self_test()
        stage = "fixture_preparation"
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_TRACE, MAX_TRACE))
        Path(PRIVATE).write_bytes(PAYLOAD)
        Path(PUBLIC).write_bytes(b"synthetic-public-fixture")
        for scenario in SCENARIOS:
            stage = "scenario_setup"
            print(json.dumps(execute(scenario), sort_keys=True, separators=(",", ":")), flush=True)
        stage = "release_comparison"
        scenario = "startup"
        print(json.dumps(release_comparison(), sort_keys=True, separators=(",", ":")), flush=True)
        return 0
    except Exception as exc:
        print(json.dumps(safe_failure(stage, scenario, exc), sort_keys=True, separators=(",", ":")),
              file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
