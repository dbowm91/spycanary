"""Execute only the two fixed first-party subjects in the qualified container."""
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import subprocess
import sys
import time

ROOT = Path("/opt/structural")
BOUND = 128
DEADLINE = 2.0
MARKER = b"synthetic marker\n"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_fixed(name):
    """Bound each pipe without temporary output files; kill/reap on refusal."""
    if name not in ("baseline", "candidate"):
        raise ValueError("fixture_name")
    path = ROOT / name
    output = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + DEADLINE
    proc = subprocess.Popen([str(path)], cwd=ROOT, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, close_fds=True)
    try:
        with selectors.DefaultSelector() as selector:
            for name in output:
                stream = getattr(proc, name)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                events = selector.select(remaining)
                if not events:
                    raise TimeoutError
                for key, _ in events:
                    part = os.read(key.fd, BOUND + 1 - len(output[key.data]))
                    if not part:
                        selector.unregister(key.fileobj)
                    else:
                        output[key.data].extend(part)
                        if len(output[key.data]) > BOUND:
                            raise ValueError("output_bound")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        code = proc.wait(timeout=remaining)
        if time.monotonic() > deadline:
            raise TimeoutError
        return code, bytes(output["stdout"]), bytes(output["stderr"])
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=DEADLINE)
        proc.stdout.close()
        proc.stderr.close()


def main():
    # Refuse before importing helpers or executing the fixtures unless this is
    # the independently inspected CI isolation environment.
    if os.uname().machine != "x86_64" or (os.geteuid(), os.getegid()) != (65532, 65532):
        raise ValueError("identity")
    if set(os.listdir("/sys/class/net")) != {"lo"} or Path("/proc/net/route").read_text().count("\n") != 1:
        raise ValueError("network")
    status = Path("/proc/self/status").read_text()
    for key in ("CapEff", "CapPrm", "CapBnd"):
        if not re.search(rf"^{key}:\s+0+$", status, re.M):
            raise ValueError("capability")
    if not re.search(r"^NoNewPrivs:\s+1$", status, re.M) or not re.search(r"^Seccomp:\s+2$", status, re.M):
        raise ValueError("security_mode")
    if not os.statvfs(ROOT).f_flag & os.ST_RDONLY:
        raise ValueError("writable_root")
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    comparator = load("joint_compare")
    flow = load("flow_capture")
    capture = flow.capture
    for name, digest in (("subject.c", comparator.SOURCE), ("flow_capture.py", comparator.FLOW),
                         ("capture.py", comparator.HELPER)):
        capture.require(capture.digest(ROOT / name) == digest, "fixture_provenance")
    capture.require(capture.IMAGE == "sha256:" + comparator.IMAGE, "image_provenance")
    static = flow.witness(ROOT, comparator.IMAGE)
    observations = {}
    for name in ("baseline", "candidate"):
        path = ROOT / name
        capture.require(not path.is_symlink() and path.is_file(), "fixture_path")
        before = capture.digest(path)
        capture.require(before == static[name]["artifact_sha256"], "artifact_identity")
        code, out, err = run_fixed(name)
        after = capture.digest(path)
        capture.require(before == after, "artifact_changed")
        capture.require(code == 0 and err == b"" and out == (MARKER if name == "candidate" else b""),
                        "runtime_coverage")
        observations[name] = {"coverage": "complete", "artifact_before_sha256": before,
                              "artifact_after_sha256": after, "stdout_bytes": len(out),
                              "marker_seen": out == MARKER, "stderr_bytes": len(err), "exit_code": code}
    runtime = {"scope": "fixed_benign_console_stdout_only", "collector": {
        "image_sha256": comparator.IMAGE, "source_sha256": comparator.SOURCE,
        "runner_sha256": capture.digest(Path(__file__)), "python_sha256": capture.digest(Path(sys.executable).resolve())},
        **observations}
    pair = {"static": static, "runtime": runtime}
    capture.require(comparator.compare(pair, runtime["collector"]["runner_sha256"])["status"] == "complete",
                    "comparison_refused")
    print(json.dumps(pair, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, TimeoutError, subprocess.TimeoutExpired):
        # No raw subject output, path, or exception details leave this boundary.
        print(json.dumps({"status": "incomplete_or_refused", "joint_delta": None,
                          "data_transfer": "not_established"}))
        raise SystemExit(1)
