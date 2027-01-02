import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))
import capa_scan as c


class CapaScan(unittest.TestCase):
    def test_snapshot_limits_and_no_follow(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input"
            source.write_bytes(b"abc")
            self.assertEqual(c.snapshot(source, root / "copy", 3, 0o400),
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            with self.assertRaises(c.Incomplete):
                c.snapshot(source, root / "over", 2, 0o400)
            (root / "link").symlink_to(source)
            with self.assertRaises(OSError):
                c.snapshot(root / "link", root / "linked", 3, 0o400)

    def test_bounded_tool_process(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = [sys.executable, "-c"]
            self.assertEqual(c.run_tool(command + ["print('ok')"], root, 2)[0:2], (0, b"ok\n"))
            with self.assertRaisesRegex(c.Incomplete, "timeout"):
                c.run_tool(command + ["import time; time.sleep(10)"], root, 0.1)
            with self.assertRaisesRegex(c.Incomplete, "output_limit"):
                c.run_tool(command + ["import sys; sys.stderr.write('x' * 100000)"], root, 2)

    def test_normalize_and_compare_scope(self):
        digest = "a" * 64
        doc = {
            "meta": {"version": c.VERSION, "flavor": "static", "sample": {"sha256": digest},
                     "analysis": {"format": "elf", "arch": "amd64", "os": "linux",
                                  "extractor": "VivisectFeatureExtractor"}},
            "rules": {
                "read file": {"meta": {"name": "read file", "namespace": "file/read",
                                       "lib": False, "is_subscope_rule": False}, "matches": [1]},
                "internal": {"meta": {"name": "internal", "namespace": "internal/limitation/static",
                                      "lib": False, "is_subscope_rule": False}, "matches": [1]},
            },
        }
        findings, limitations = c.normalize(json.dumps(doc), digest)
        self.assertEqual(limitations, ["internal"])
        self.assertEqual(findings, [{"rule": "read file", "namespace": "file/read", "matches": 1}])
        with self.assertRaises(c.Incomplete):
            c.normalize(json.dumps(doc), "b" * 64)
        before = {"artifact_sha256": digest, "tool_sha256": "c" * 64,
                  "coverage": "analyzer_completed", "findings": findings}
        after = {**before, "artifact_sha256": "b" * 64, "findings": []}
        self.assertEqual(c.compare(before, after)[0]["candidate_matches"], 0)
        self.assertIsNone(c.compare(before, {**after, "coverage": "incomplete"}))
        self.assertIsNone(c.compare(before, before))


if __name__ == "__main__":
    unittest.main()
