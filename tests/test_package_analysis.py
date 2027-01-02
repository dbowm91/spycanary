"""One local first-party nested package routing comparison; no subject is run."""
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_package_inventory import ar, asar, tar

CLI = Path(__file__).resolve().parents[1] / "pipeline/package_analysis.py"
BEFORE = b'import requests\nvalue = "example"\nrequests.post("http://127.0.0.1:1", data=value)\n'
AFTER = b'import os\nimport requests\nvalue = os.getenv("SYNTHETIC_ONLY")\nrequests.post("http://127.0.0.1:1", data=value)\n'


def packaged(source, opaque, extension=".py"):
    note = b"unchanged"
    shared = {"size": len(source), "offset": "0"}
    inner = asar({"module": shared, "module" + extension: shared,
                  "note.txt": {"size": len(note), "offset": str(len(source))},
                  "opaque.bin": {"size": len(opaque), "offset": str(len(source) + len(note))}},
                 source + note + opaque)
    shared_archive = {"size": len(inner), "offset": "0"}
    outer = asar({"nested.asar": shared_archive, "nested-alias": shared_archive}, inner)
    return ar([("debian-binary", b"2.0\n"), ("data.tar.xz", lzma.compress(tar("app.asar", outer), preset=0))])


class PackageAnalysis(unittest.TestCase):
    def test_nested_alias_changed_source_routes_only_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / "before.deb", root / "after.deb"
            before.write_bytes(packaged(BEFORE, b"old"))
            after.write_bytes(packaged(AFTER, b"new"))
            cli = [sys.executable, "-B", str(CLI), "deb", str(before), str(after)]
            result = subprocess.run(cli, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["candidate"]["components"][0]["sha256"], hashlib.sha256(after.read_bytes()).hexdigest())
            self.assertEqual(report["unchanged_leaf_digests"], 2) # marker and Debian version
            self.assertEqual(len(report["changed_leaf_analysis"]), 2)
            routed = next(x for x in report["changed_leaf_analysis"] if x["route"] == "python_source_flow")
            self.assertEqual(routed["status"], "supported_subset")
            self.assertEqual(routed["component_sha256"], hashlib.sha256(AFTER).hexdigest())
            self.assertEqual(len(routed["component_ids"]), 2)
            rows = [report["candidate"]["components"][i] for i in routed["component_ids"]]
            self.assertEqual(rows[0]["physical_id"], rows[1]["physical_id"])
            self.assertEqual({row["name"] for row in rows}, {"module", "module.py"})
            self.assertEqual(len(routed["evidence"]["leads"]), 1)
            self.assertEqual(routed["evidence"]["leads"][0]["category"], "environment")
            other = next(x for x in report["changed_leaf_analysis"] if x["route"] is None)
            self.assertEqual(other["status"], "unrouted")
            self.assertIsNone(other["evidence"])
            self.assertEqual(report["whole_artifact_coverage"], "not_established")
            self.assertNotIn(b"SYNTHETIC_ONLY", result.stdout)
            # Truncated input must never produce a misleading analyzed report.
            after.write_bytes(after.read_bytes()[:-40])
            refused = subprocess.run(cli, capture_output=True, timeout=10)
            self.assertEqual(refused.returncode, 1)
            self.assertNotIn("changed_leaf_analysis", json.loads(refused.stdout))


    def test_windows_magic_routes_without_changing_tool_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / "before.deb", root / "after.deb"
            before.write_bytes(packaged(b"MZold", b"same", ".exe"))
            after.write_bytes(packaged(b"MZnew", b"same", ".exe"))
            result = subprocess.run([sys.executable, "-B", str(CLI), "deb", str(before), str(after)],
                                    capture_output=True, timeout=10, check=True)
            item = json.loads(result.stdout)["changed_leaf_analysis"][0]
            self.assertEqual((item["route"], item["status"], item["evidence"]),
                             ("capa", "tool_not_configured", None))

    def test_macho_route_without_tool_is_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / "before.deb", root / "after.deb"
            before.write_bytes(packaged(b"\xcf\xfa\xed\xfeold", b"same", ".macho"))
            after.write_bytes(packaged(b"\xcf\xfa\xed\xfenew", b"same", ".macho"))
            result = subprocess.run([sys.executable, "-B", str(CLI), "deb", str(before), str(after)],
                                    capture_output=True, timeout=10, check=True)
            report = json.loads(result.stdout)
            item = report["changed_leaf_analysis"][0]
            self.assertEqual((item["route"], item["status"], item["evidence"]),
                             ("macho_import_branches", "tool_not_configured", None))
            self.assertEqual(report["staged_bytes"], 0)

    def test_javascript_route_without_tool_is_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before, after = root / "before.deb", root / "after.deb"
            before.write_bytes(packaged(b"const x = 1;", b"same", ".js"))
            after.write_bytes(packaged(b"const x = 2;", b"same", ".js"))
            result = subprocess.run([sys.executable, "-B", str(CLI), "deb", str(before), str(after)],
                                    capture_output=True, timeout=10, check=True)
            report = json.loads(result.stdout)
            item = report["changed_leaf_analysis"][0]
            self.assertEqual(item["route"], "javascript_structure")
            self.assertEqual(item["status"], "tool_not_configured")
            self.assertIsNone(item["evidence"])
            self.assertEqual(report["staged_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
