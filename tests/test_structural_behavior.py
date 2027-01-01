"""Non-executing controls; the dedicated CI job alone runs fixed subjects."""
import importlib.util
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent / "structural-behavior"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


trace = load("trace_fixture")
joint = load("joint_compare")


def trace_fixture(role):
    category = "public" if role == "baseline" else "private"
    marker = trace.ROOT + "/" + category + ".marker"
    rows = [
        f'41 execve("{trace.ROOT}/{role}", [...], ...) = 0',
        '41 openat(AT_FDCWD</opt/structural>, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>',
        '41 close(3</etc/ld.so.cache>) = 0',
        '41 openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3</usr/lib/x86_64-linux-gnu/libc.so.6>',
        '41 read(3</usr/lib/x86_64-linux-gnu/libc.so.6>, ""..., 832) = 832',
        '41 pread64(3</usr/lib/x86_64-linux-gnu/libc.so.6>, ""..., 784, 64) = 784',
        '41 close(3</usr/lib/x86_64-linux-gnu/libc.so.6>) = 0',
        f'41 openat(AT_FDCWD</opt/structural>, "{marker}", O_RDONLY) = 3<{marker}>',
        f'41 read(3<{marker}>, ""..., 1) = 1',
        f'41 close(3<{marker}>) = 0',
    ]
    if role == "candidate":
        rows += [
            "41 socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3<TCP:[28]>",
            '41 connect(3<TCP:[28]>, {sa_family=AF_INET, sin_port=htons(24680), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 ECONNREFUSED (Connection refused)',
            "41 close(3<TCP:[28]>) = 0",
        ]
    return ("\n".join(rows + ["41 exit_group(0) = ?", "41 +++ exited with 0 +++"]) + "\n").encode()


def graph(role, artifact):
    possible = ["file_close", "file_open", "file_read"]
    linked = possible + ["socket_connect", "socket_create"]
    return {"artifact_sha256": artifact, "code_output_sha256": "a"*64, "plt_output_sha256": "b"*64,
            "coverage": {"status": "complete", "scope": joint.SCOPE, "section_bytes": 100,
                         "instructions": 40, "cfg_edges": 50}, "functions": 3,
            "possible_functions": 2 if role == "baseline" else 3, "possible_instructions": 20,
            "linked_classes": linked, "possible_classes": possible if role == "baseline" else linked}


def record():
    files = joint.expected_files()
    identities = {"baseline": "1"*64, "candidate": "2"*64}
    manifest = "".join(identities[k] + "  " + k + "\n" for k in identities).encode()
    collector = {"image_sha256": joint.IMAGE, "files": files, "tools":
                 {k: "3"*64 for k in ("compiler", "objdump", "strace", "python")},
                 "artifact_manifest_sha256": hashlib.sha256(manifest).hexdigest()}
    static = {"schema_version": 2, "scope": joint.SCOPE, "status": "complete",
              "artifact_execution": "not_run", "path_feasibility": "not_established", "data_transfer": "not_established",
              "baseline": graph("baseline", identities["baseline"]), "candidate": graph("candidate", identities["candidate"]),
              "possible_delta": {"added": ["socket_connect", "socket_create"], "removed": []}}
    runtime = {}
    behavior = {"schema_version": 1, "source_kind": "synthetic_fixture_comparison", "policy": joint.POLICY}
    _, _, policy = joint.policy_contract(joint.POLICY)
    for role, version in (("baseline", "1.0"), ("candidate", "1.1")):
        raw = trace_fixture(role)
        observed = trace.parse(raw, role)
        artifact = identities[role]
        fixture = {"schema_version": 1, "source_kind": "synthetic_fixture", "declared_subject_sha256": artifact,
                   "events": observed.pop("events")}
        runtime[role] = {**observed, "artifact_before_sha256": artifact, "artifact_after_sha256": artifact,
                         "trace_sha256": hashlib.sha256(raw).hexdigest(),
                         "fixture_sha256": joint.digest(fixture), "exit_code": 0, "stdout_bytes": 0,
                         "stderr_bytes": 0, "coverage": "complete"}
        behavior[role] = {"artifact_sha256": artifact, "version": version, "scenario_sha256": joint.SCENARIO,
                          "collector_sha256": joint.digest(collector), "policy_sha256": policy,
                          "coverage": {"status": "complete", "channels": ["process", "file_read", "connect"], "lost_events": 0},
                          "fixture": fixture}
    return {"schema_version": 1, "scope": joint.TRACE_SCOPE, "collector": collector,
            "static": static, "runtime": runtime, "behavior": behavior}


class StructuralBehaviorTest(unittest.TestCase):
    def test_marker_and_socket_trace_is_bounded_and_classified(self):
        for role in ("baseline", "candidate"):
            result = trace.parse(trace_fixture(role), role)
            self.assertEqual(result["observed_send_bytes"], 0)
            self.assertEqual(result["socket_creates"], int(role == "candidate"))
            self.assertEqual(result["connection_attempts"], int(role == "candidate"))
            output = json.dumps(result)
            self.assertNotIn("/opt/", output)
            self.assertNotIn("127.0.0.1", output)
            self.assertEqual(result["events"][0]["process"], 1)

    def test_trace_with_unknown_or_incomplete_scope_refuses(self):
        raw = trace_fixture("candidate")
        for broken in (
            raw[:-1], raw.replace(b"+++ exited with 0 +++", b"+++ exited with 1 +++"),
            raw.replace(b"41 exit_group(0) = ?", b"42 exit_group(0) = ?"),
            raw.replace(b"127.0.0.1", b"127.0.0.2"),
            raw.replace(b"ECONNREFUSED (Connection refused)", b"ETIMEDOUT"),
            raw.replace(b" = -1 ECONNREFUSED (Connection refused)", b" = 0"),
            raw.replace(b"41 close(3<TCP:[28]>) = 0\n", b""),
            raw.replace(b"41 socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3<TCP:[28]>\n", b""),
            raw.replace(b'41 read(3</opt/structural/private.marker>, ""..., 1) = 1\n', b""),
            raw.replace(b"private.marker", b"unknown.marker"),
            raw.replace(b"41 exit_group(0) = ?", b"41 write(3<TCP:[28]>, \"\"..., 1) = 1\n41 exit_group(0) = ?"),
            raw.replace(b"41 exit_group(0) = ?", b"41 sendto(3<TCP:[28]>, \"\"..., 1, 0, NULL, 0) = 1\n41 exit_group(0) = ?"),
            raw + b"x" * trace.MAX_TRACE,
        ):
            with self.subTest(length=len(broken)):
                with self.assertRaises(ValueError):
                    trace.parse(broken, "candidate")

    def test_same_artifact_joint_comparison_and_refusals(self):
        doc = record()
        result = joint.compare(doc, joint.expected_files())
        joint.oracle(result)
        self.assertEqual(joint.negatives(doc, joint.expected_files()), 21)
        self.assertEqual(result["observed_socket_create_delta"], 1)
        self.assertEqual(result["data_transfer"], "not_established")

    def test_fixed_source_and_frozen_analyzers_unchanged(self):
        repo = ROOT.parents[1]
        self.assertEqual(joint.sha_file(ROOT / "subject.c"), joint.SOURCE)
        for file, digest in (
            ("tests/structural-cfg/analyzer_cfg.py", joint.ANALYZER),
            ("tests/structural-generic/analyzer.py", joint.BASELINE),
            ("tests/structural-capture/capture.py", joint.HELPER),
        ):
            self.assertEqual(joint.sha_file(repo / file), digest)


if __name__ == "__main__":
    unittest.main()
