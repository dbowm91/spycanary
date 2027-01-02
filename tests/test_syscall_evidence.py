"""Exercise the local entry point using retained actual receipts and mocked text."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-B", str(ROOT / "pipeline/syscall_evidence.py")]


class SyscallEvidence(unittest.TestCase):
    def invoke(self, args, raw=b""):
        return subprocess.run(CLI + args, input=raw, capture_output=True, timeout=5)

    def test_real_historical_receipts_remain_separate(self):
        reports = {}
        for case in ("read-connect", "actual_private_write", "unsupported_descriptor"):
            result = self.invoke(["historical", case])
            self.assertEqual(result.returncode, 0)
            report = json.loads(result.stdout)
            self.assertFalse(report["raw_trace_retained"])
            self.assertEqual(report["data_transfer"], "not_established")
            reports[case] = report
        joint, writes, unsupported = reports.values()
        self.assertNotEqual(joint["artifact_sha256"], writes["artifact_sha256"])
        self.assertEqual(joint["channels"]["socket"]["delta"]["connect:controlled_local:failed"], 1)
        self.assertEqual(writes["channels"]["file_io"]["delta"]["file_write_bytes:synthetic_private_file"], 2)
        self.assertIsNone(writes["channels"]["socket"]["delta"])
        self.assertIsNone(unsupported["channels"]["file_io"]["delta"])

    def test_declared_text_parse_cannot_claim_actual_capture(self):
        # Reuse established parser-control text. It is not an observed trace.
        from test_structural_behavior import trace_fixture
        from test_file_write_capture import raw
        for profile, subject, data in (("read-connect", "candidate", trace_fixture("candidate")),
                                      ("file-write", "private_write", raw("private_write"))):
            args = ["trace", "--profile", profile, "--subject", subject,
                    "--artifact-sha256", "1"*64, "--collector-sha256", "2"*64,
                    "--scenario-sha256", "3"*64, "--trace-sha256", hashlib.sha256(data).hexdigest()]
            result = self.invoke(args, data)
            self.assertEqual(result.returncode, 0)
            self.assertNotIn(b"/opt/", result.stdout)
            report = json.loads(result.stdout)
            self.assertEqual(report["capture_coverage"], "unverified")
            self.assertIsNone(report["lost_events"])
            self.assertEqual(report["runtime_behavior"], "declared_not_independently_verified")
            if profile == "read-connect":
                self.assertEqual(report["counts"]["connect:controlled_local:failed"], 1)
            else:
                self.assertEqual(report["counts"]["file_write_bytes:synthetic_private_file"], 2)
            result = self.invoke(args, data[:-1])
            self.assertEqual(result.returncode, 1)
            self.assertIsNone(json.loads(result.stdout)["counts"])
            # Even repinning truncated text cannot bypass parser closure.
            args[-1] = hashlib.sha256(data[:-1]).hexdigest()
            self.assertEqual(self.invoke(args, data[:-1]).returncode, 1)


if __name__ == "__main__":
    unittest.main()
