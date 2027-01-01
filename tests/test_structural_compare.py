import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pipeline"))
import structural_compare as MOD


def record(artifact, source, output, sockets):
    return {
        "artifact_sha256": artifact * 64, "source_sha256": source * 64,
        "collector": {"image_sha256": "a" * 64, "compiler_sha256": "b" * 64,
                      "analyzer_sha256": "c" * 64, "fixture_sha256": "d" * 64},
        "coverage": {"status": "complete", "scope": "dynamic_undefined_function_imports_only"},
        "evidence": {"analyzer_output_sha256": output * 64,
                     "dynamic_symbol_rows": 12, "undefined_function_names": 7,
                     "classes": {"file_open": 1, "file_read": 1,
                                 "socket_create": sockets, "socket_connect": sockets}},
    }


def fixture():
    return {"schema_version": 1, "source_kind": "synthetic_elf_import_comparison",
            "baseline": record("1", "2", "3", 0),
            "candidate": record("4", "5", "6", 1)}


def encode(doc):
    return json.dumps(doc).encode()


class StructuralTests(unittest.TestCase):
    def test_matched_pair_and_zero_delta_are_nonverdict(self):
        doc = fixture()
        raw = encode(doc)
        result = MOD.compare(raw)
        self.assertEqual(result["input_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["class_delta"], {"socket_create": 1, "socket_connect": 1})
        self.assertEqual(result["assessment"], "structural_change_observed")
        self.assertEqual(result["artifact_execution"], "not_run")
        self.assertEqual(result["runtime_behavior"], "untested")
        self.assertEqual(result["data_transfer"], "not_established")
        doc["candidate"]["evidence"]["classes"] = doc["baseline"]["evidence"]["classes"].copy()
        result = MOD.compare(encode(doc))
        self.assertEqual(result["class_delta"], {})
        self.assertEqual(result["assessment"], "no_structural_change_observed")
        self.assertIn("not_a_clean_or_malicious_verdict", result["limitations"])

    def test_missing_or_unsupported_can_never_be_zero(self):
        for side in ("baseline", "candidate"):
            for status in ("not_collected", "unsupported", "truncated", "error"):
                with self.subTest(side=side, status=status):
                    doc = fixture()
                    doc[side]["coverage"] = {"status": status, "scope": None}
                    doc[side]["evidence"] = None
                    result = MOD.compare(encode(doc))
                    self.assertIsNone(result["class_delta"])
                    self.assertEqual(result["assessment"], "incomplete_comparison")
                    self.assertIsNone(result[side]["evidence"])

    def test_any_collector_mismatch_withholds_delta(self):
        for key in fixture()["candidate"]["collector"]:
            doc = fixture()
            doc["candidate"]["collector"][key] = "f" * 64
            result = MOD.compare(encode(doc))
            self.assertEqual(result["assessment"], "collector_mismatch")
            self.assertIsNone(result["class_delta"])

    def test_inconsistent_evidence_and_provenance_rejected(self):
        for change in (
            lambda d: d["candidate"]["coverage"].update(scope=None),
            lambda d: d["candidate"]["coverage"].update(status="unsupported"),
            lambda d: d["candidate"].update(evidence=None),
            lambda d: d["candidate"].update(artifact_sha256="1" * 64),
            lambda d: d["candidate"].update(artifact_sha256="invalid"),
            lambda d: d["candidate"]["evidence"].update(dynamic_symbol_rows=4097),
            lambda d: d["candidate"]["evidence"].update(undefined_function_names=2),
            lambda d: d["candidate"]["evidence"]["classes"].update(socket_connect=True),
            lambda d: d["candidate"]["evidence"]["classes"].update(socket_connect=2),
            lambda d: d["candidate"]["evidence"]["classes"].pop("file_open"),
        ):
            doc = fixture()
            change(doc)
            with self.assertRaises(ValueError):
                MOD.compare(encode(doc))

    def test_cli_sanitized_refusal_and_bounds(self):
        cmd = [sys.executable, "-B", str(ROOT / "pipeline/structural_compare.py")]
        good = subprocess.run(cmd, input=encode(fixture()), capture_output=True, check=True)
        self.assertEqual(json.loads(good.stdout)["class_delta"], {"socket_create": 1, "socket_connect": 1})
        doc = fixture()
        doc["candidate"]["evidence"]["raw_symbols"] = "synthetic-private-value"
        for raw in (encode(doc), b'{"schema_version":1,"schema_version":1}',
                    b" " * (MOD.MAX_INPUT + 1), encode(fixture())[:-1]):
            bad = subprocess.run(cmd, input=raw, capture_output=True)
            self.assertEqual(bad.returncode, 1)
            self.assertEqual(bad.stdout, b"")
            self.assertNotIn(b"synthetic-private-value", bad.stderr)


if __name__ == "__main__":
    unittest.main()
