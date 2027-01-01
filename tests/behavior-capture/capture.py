"""Independent trace witness for fixed synthetic subjects; no artifact runner."""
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
from subject import PRIVATE, PUBLIC, LOCAL, NONLOCAL, SCENARIOS

MAX_TRACE = 256 * 1024
PAYLOAD = b"synthetic-private-canary-7c9"
LINE = re.compile(r"^(\d+)\s+(.*)$")
CLONE = re.compile(r"^(?:clone3?|fork|vfork)\(.*\)\s+=\s+(\d+)$")
EXIT = re.compile(r"^\+\+\+ exited with (\d+) \+\+\+$")
READ = re.compile(r"^read\(\d+<([^>]+)>,.*\)\s+=\s+(\d+)$")


def trace_events(raw):
    if not 0 < len(raw) <= MAX_TRACE:
        raise ValueError("trace bound")
    events, ids, live, pending = [], {}, set(), {}
    sends = 0

    def emit(kind, pid, **fields):
        if len(events) >= 2048:
            raise ValueError("event bound")
        events.append(dict(seq=len(events) + 1, kind=kind, process=ids[pid], **fields))

    for line in raw.decode("utf-8", errors="strict").splitlines():
        match = LINE.fullmatch(line)
        if not match:
            raise ValueError("unrecognized trace row")
        pid, call = int(match[1]), match[2]
        if call.endswith("<unfinished ...>"):
            if pid in pending:
                raise ValueError("duplicate unfinished syscall")
            pending[pid] = call.removesuffix("<unfinished ...>").rstrip()
            continue
        if call.startswith("<... "):
            resumed = re.fullmatch(r"<\.\.\. (\w+) resumed>(.*)", call)
            previous = pending.pop(pid, None)
            if resumed is None or previous is None or not previous.startswith(resumed[1] + "("):
                raise ValueError("unmatched syscall")
            call = previous + resumed[2]
        if not ids:
            if not call.startswith("execve(") or not call.endswith("= 0"):
                raise ValueError("missing root execution")
            ids[pid] = 1
            live.add(pid)
            emit("process_start", pid, parent=None)
            continue
        creation = CLONE.fullmatch(call)
        if creation:
            child = int(creation[1])
            if pid not in live or child in ids:
                raise ValueError("invalid child ownership")
            ids[child] = len(ids) + 1
            live.add(child)
            emit("process_start", child, parent=ids[pid])
            continue
        ended = EXIT.fullmatch(call)
        if ended:
            if pid not in live or ended[1] != "0":
                raise ValueError("unexpected exit")
            emit("process_exit", pid)
            live.remove(pid)
            continue
        file_read = READ.fullmatch(call)
        if file_read and file_read[1] in (PRIVATE, PUBLIC):
            if pid not in live:
                raise ValueError("unowned read")
            emit("file_read", pid, category="synthetic_private_file" if file_read[1] == PRIVATE else "synthetic_public_file",
                 outcome="succeeded", bytes_read=int(file_read[2]))
            continue
        if call.startswith("read(") and (PRIVATE in call or PUBLIC in call):
            raise ValueError("unclassified fixture read")
        if call.startswith("connect("):
            if pid not in live:
                raise ValueError("unowned connection")
            local = 'sin_port=htons(24680)' in call and 'inet_addr("127.0.0.1")' in call
            nonlocal_ = 'sin_port=htons(9)' in call and 'inet_addr("192.0.2.1")' in call
            if local and re.search(r"\)\s+=\s+0$", call):
                emit("connect", pid, endpoint="controlled_local", outcome="succeeded")
            elif nonlocal_ and re.search(r"\)\s+=\s+-1 (?:ENETUNREACH|EHOSTUNREACH|EACCES|EPERM)\b", call):
                emit("connect", pid, endpoint="nonlocal_denied", outcome="denied")
            else:
                raise ValueError("unclassified connection")
        elif call.startswith("sendto("):
            sent = re.search(r"\)\s+=\s+(\d+)$", call)
            if pid not in live or not sent:
                raise ValueError("unclassified send")
            sends += int(sent[1])
    if live or pending or not events:
        raise ValueError("incomplete trace")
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
    for malformed in (
        raw.replace(b"+++ exited with 0 +++", b"+++ exited with 1 +++"),
        raw.replace(b"127.0.0.1", b"127.0.0.2"),
        raw + b"garbage",
        raw.replace(b"41 <... clone resumed>) = 42\n", b""),
    ):
        try:
            trace_events(malformed)
        except ValueError:
            pass
        else:
            raise AssertionError("bad trace accepted")


def assert_containment():
    if os.getuid() != 65532 or os.getgid() != 65532:
        raise RuntimeError("nonroot required")
    status = Path("/proc/self/status").read_text()
    if not re.search(r"^CapEff:\s+0+$", status, re.M) or not re.search(r"^NoNewPrivs:\s+1$", status, re.M):
        raise RuntimeError("unexpected process permissions")
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise RuntimeError("unexpected network interface")
    if len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise RuntimeError("unexpected route")
    if any(Path(path).exists() for path in ("/workspace", "/github", "/var/run/docker.sock")):
        raise RuntimeError("unexpected host path")
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        raise RuntimeError("root filesystem is writable")


def execute(scenario):
    if scenario not in SCENARIOS:
        raise ValueError("fixed fixture only")
    trace = Path("/tmp/trace")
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
                        raise RuntimeError("sink bound")
                receipt.append(bytes(data))
        except TimeoutError:
            receipt.append(None)
        except Exception:
            receipt.append("failed")

    worker = threading.Thread(target=receive)
    if scenario != "nonlocal-denied":
        worker.start()
    try:
        with open(os.devnull, "wb") as discard:
            proc = subprocess.run(
                ["/usr/bin/strace", "-f", "-q", "-yy", "-s", "0",
                 "-e", "trace=execve,clone,clone3,fork,vfork,read,connect,sendto,exit,exit_group",
                 "-e", "signal=none", "-o", str(trace), sys.executable, "-I", "-B",
                 "/opt/capture/subject.py", scenario],
                stdout=discard, stderr=discard, timeout=6, check=False,
                env={"PATH": "/usr/local/bin:/usr/bin", "LANG": "C"},
            )
        if scenario != "nonlocal-denied":
            worker.join(9)
            if worker.is_alive():
                raise RuntimeError("sink timeout")
        if proc.returncode != 0 or not trace.is_file():
            raise RuntimeError("trace execution unavailable")
        with trace.open("rb") as stream:
            raw = stream.read(MAX_TRACE + 1)
        events, sends = trace_events(raw)
        encoded = json.dumps({
            "schema_version": 1, "source_kind": "synthetic_fixture",
            "declared_subject_sha256": hashlib.sha256(Path("/opt/capture/subject.py").read_bytes()).hexdigest(),
            "events": events,
        }, sort_keys=True, separators=(",", ":")).encode()
        normalized = normalize(encoded)
        expect_lead = scenario in ("send", "connect-only", "nonlocal-denied")
        if bool(normalized["temporal_leads"]) != expect_lead:
            raise RuntimeError("temporal control mismatch")
        if sum(event["kind"] == "file_read" for event in events) != 1 or sum(event["kind"] == "connect" for event in events) != 1:
            raise RuntimeError("missing exact read/connect observation")
        expected_count = 2 if scenario == "child-connect" else 1
        if sum(event["kind"] == "process_start" for event in events) != expected_count or sum(event["kind"] == "process_exit" for event in events) != expected_count:
            raise RuntimeError("missing process observation")
        if scenario == "send":
            if receipt != [PAYLOAD] or sends != len(PAYLOAD):
                raise RuntimeError("local transfer mismatch")
        elif scenario == "nonlocal-denied":
            if receipt or sends or not any(e.get("endpoint") == "nonlocal_denied" for e in events):
                raise RuntimeError("denied control mismatch")
        elif receipt != [b""] or sends:
            raise RuntimeError("unexpected payload")
        return {
            "scenario": scenario, "raw_trace_sha256": hashlib.sha256(raw).hexdigest(),
            "normalized_fixture_sha256": normalized["fixture_sha256"],
            "events": normalized["events"], "temporal_leads": normalized["temporal_leads"],
            "observed_send_bytes": sends,
            "local_sink_bytes": len(receipt[0]) if receipt else None,
            "local_sink_sha256": hashlib.sha256(receipt[0]).hexdigest() if receipt else None,
            "source_kind": "isolated_first_party_synthetic_witness",
        }
    finally:
        sink.close()
        if worker.is_alive():
            worker.join(10)
        trace.unlink(missing_ok=True)


def main():
    assert_containment()
    parser_self_test()
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_TRACE, MAX_TRACE))
    Path(PRIVATE).write_bytes(PAYLOAD)
    Path(PUBLIC).write_bytes(b"synthetic-public-fixture")
    for scenario in SCENARIOS:
        print(json.dumps(execute(scenario), sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("isolated synthetic capture failed closed", file=sys.stderr)
        sys.exit(1)
