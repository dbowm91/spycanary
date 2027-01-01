import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import subprocess
import sys
import unittest

PATH = Path(__file__).resolve().parents[1] / "pipeline" / "package_inventory.py"
SPEC = importlib.util.spec_from_file_location("package_inventory", PATH)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def asar(files, payload):
    text = json.dumps({"files": files}, separators=(",", ":")).encode()
    body = struct.pack("<I", len(text)) + text + b"\0" * (-len(text) % 4)
    header = struct.pack("<I", len(body)) + body
    return struct.pack("<II", 4, len(header)) + header + payload


def tar(name, data, kind=tarfile.REGTYPE):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as file:
        info = tarfile.TarInfo(name)
        info.type = kind
        info.size = len(data)
        file.addfile(info, io.BytesIO(data))
    return out.getvalue()


def ar(members):
    result = bytearray(b"!<arch>\n")
    for name, data in members:
        result.extend(f"{name + '/':16}{0:12}{0:6}{0:6}{'100644':8}{len(data):10}".encode())
        result.extend(b"`\n")
        result.extend(data)
        if len(data) % 2:
            result.extend(b"\n")
    return bytes(result)


class PackageInventoryTests(unittest.TestCase):
    def test_nested_gzip_tar_asar_alias_identity_and_digest(self):
        payload = b"blind unknown body\x00\xff"
        entry = {"size": len(payload), "offset": "0"}
        archive = asar({"alpha": entry, "beta": entry}, payload)
        packed = tar("./app.asar", archive)
        raw = ar([("debian-binary", b"2.0\n"), ("data.tar.gz", gzip.compress(packed))])
        result = MOD.Inventory().inspect(raw, "deb")
        rows = result["components"]
        alpha, beta = [row for row in rows if row["name"] in ("alpha", "beta")]
        self.assertNotEqual(alpha["id"], beta["id"])
        self.assertEqual(alpha["physical_id"], beta["physical_id"])
        self.assertEqual(alpha["offset"], len(archive) - len(payload))
        self.assertEqual(alpha["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(alpha["sha256"], beta["sha256"])
        self.assertEqual(alpha["entropy"], beta["entropy"])
        self.assertEqual(next(row for row in rows if row["name"] == "app.asar")["offset"], 512)
        self.assertEqual(result["expanded_bytes"], len(packed))

    def test_partial_and_contained_overlap_or_conflicting_alias_refused(self):
        for second in ({"size": 3, "offset": "2"}, {"size": 1, "offset": "1"},
                       {"size": 4, "offset": "0", "executable": True}):
            raw = asar({"a": {"size": 4, "offset": "0"}, "b": second}, b"abcdef")
            with self.assertRaises(MOD.Rejected):
                MOD.Inventory().inspect(raw, "asar")

    def test_malformed_and_path_types(self):
        raw = asar({"a": {"size": 5, "offset": "0"}}, b"hello")
        for end in range(len(raw)):
            with self.assertRaises(MOD.Rejected):
                MOD.Inventory().inspect(raw[:end], "asar")
        for data, kind in [(asar({"..": {"size": 0, "offset": "0"}}, b""), "asar"),
                           (asar({"a": {"link": "b"}}, b""), "asar"),
                           (tar("../outside", b"abc"), "tar"),
                           (tar("link", b"", tarfile.SYMTYPE), "tar"),
                           (ar([("debian-binary", b"2.0\n"),
                                ("data.tar.xz", b"unsupported")]), "deb"),
                           (ar([("debian-binary", b"2.0\n"),
                                ("data.tar.gz", gzip.compress(tar("x", b"y")) + b"junk")]), "deb")]:
            with self.assertRaises(MOD.Rejected):
                MOD.Inventory().inspect(data, kind)

    def test_nested_alias_once_and_other_container_corruption(self):
        inner = asar({"child": {"size": 3, "offset": "0"}}, b"xyz")
        entry = {"size": len(inner), "offset": "0"}
        outer = asar({"opaque": entry, "nested.asar": entry}, inner)
        result = MOD.Inventory().inspect(outer, "asar")
        self.assertEqual(sum(row["name"] == "child" for row in result["components"]), 1)
        self.assertEqual(len(result["coverage"]), 2)
        broken = bytearray(tar("safe", b"data"))
        broken[0] ^= 1
        with self.assertRaises(MOD.Rejected):
            MOD.Inventory().inspect(bytes(broken), "tar")
        with self.assertRaises(MOD.Rejected):
            MOD.Inventory().inspect(ar([("debian-binary", b"2.0\n"),
                                        ("data.tar", tar("a", b"x")),
                                        ("data.tar.gz", gzip.compress(tar("b", b"y")))]), "deb")
        info = {"size": 0, "offset": "0"}
        valid = asar({"empty": info}, b"")
        self.assertEqual(MOD.Inventory().inspect(valid, "asar")["components"][1]["size"], 0)

    def test_exact_limits_and_cli(self):
        archive = asar({"x": {"size": 4, "offset": "0"}}, b"abcd")
        inv = MOD.Inventory()
        inv.work = MOD.MAX_WORK
        with self.assertRaises(MOD.Rejected):
            inv.inspect(archive, "asar")
        inv = MOD.Inventory()
        inv.entries = MOD.MAX_ENTRIES
        with self.assertRaises(MOD.Rejected):
            inv.inspect(archive, "asar")
        inv = MOD.Inventory()
        inv.expanded = MOD.MAX_OUTPUT - 1
        with self.assertRaises(MOD.Rejected):
            inv.inspect(ar([("debian-binary", b"2.0\n"),
                            ("data.tar.gz", gzip.compress(tar("x", b"y")))]), "deb")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            path.write_bytes(archive)
            out = subprocess.run([sys.executable, str(PATH), "asar", str(path)],
                                 check=True, capture_output=True)
            self.assertEqual(json.loads(out.stdout)["components"][1]["sha256"],
                             hashlib.sha256(b"abcd").hexdigest())


if __name__ == "__main__":
    unittest.main()
