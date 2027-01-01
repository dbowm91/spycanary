"""Generated, local-only fixtures for the explicit large streaming profile."""
from dataclasses import replace
import hashlib
import io
import lzma
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

from test_package_inventory import ar, asar, tar, MOD as SMALL

PIPELINE = Path(__file__).resolve().parents[1] / "pipeline"
sys.path.insert(0, str(PIPELINE))
import package_inventory_stream as STREAM
sys.path.pop(0)

MIB = 1024 * 1024


def inspect(data, kind, limits=STREAM.Limits()):
    return STREAM.StreamInventory(limits).inspect(io.BytesIO(data), len(data), kind)


def xz_deb(packed):
    return ar([("debian-binary", b"2.0\n"), ("data.tar.xz", lzma.compress(packed, preset=0))])


def ar_header(name, size):
    return (f"{name + '/':16}{0:12}{0:6}{0:6}{'100644':8}{size:10}".encode() + b"`\n")


def make_large_deb(path, compressed):
    """Generate a >64 MiB package without materializing an archive in RAM."""
    leaf_size = 65 * MIB + 3
    nested = asar({"leaf": {"size": 5, "offset": "0"}}, b"inner")
    small = b"small sibling"
    large_entry = {"size": leaf_size, "offset": "0"}
    nested_entry = {"size": len(nested), "offset": str(leaf_size)}
    header = asar({"big": large_entry, "big-alias": large_entry,
                   "nested.asar": nested_entry, "nested-alias": nested_entry,
                   "small": {"size": len(small), "offset": str(leaf_size + len(nested))}}, b"")
    info = tarfile.TarInfo("./application.asar")
    info.size = len(header) + leaf_size + len(nested) + len(small)
    rng = random.Random(34127)
    hasher = hashlib.sha256()
    encoder = lzma.LZMACompressor(format=lzma.FORMAT_XZ, preset=0)
    with compressed.open("wb") as file:
        def write(data):
            file.write(encoder.compress(data))
        write(info.tobuf(format=tarfile.USTAR_FORMAT))
        write(header)
        remaining = leaf_size
        while remaining:
            data = rng.randbytes(min(STREAM.CHUNK, remaining))
            hasher.update(data)
            write(data)
            remaining -= len(data)
        write(nested)
        write(small)
        write(b"\0" * (-info.size % 512))
        write(b"\0" * 1024)
        file.write(encoder.flush())
    compressed_size = compressed.stat().st_size
    with path.open("wb") as output, compressed.open("rb") as source:
        output.write(b"!<arch>\n")
        output.write(ar_header("debian-binary", 4))
        output.write(b"2.0\n")
        output.write(ar_header("data.tar.xz", compressed_size))
        shutil.copyfileobj(source, output, STREAM.CHUNK)
        if compressed_size % 2:
            output.write(b"\n")
    return leaf_size, hasher.hexdigest(), len(header), small


class StreamingInventoryTests(unittest.TestCase):
    def test_small_profile_parity_raw_and_nested(self):
        payload = b"opaque\x00\xff"
        inner = asar({"leaf": {"size": len(payload), "offset": "0"}}, payload)
        entry = {"size": len(inner), "offset": "0"}
        outer = asar({"nested.asar": entry, "alias": entry}, inner)
        packed = tar("./app.asar", outer)
        for data, kind in ((outer, "asar"), (packed, "tar"),
                           (ar([("debian-binary", b"2.0\n"), ("data.tar", packed)]), "deb")):
            old = SMALL.Inventory().inspect(data, kind)
            new = inspect(data, kind)
            self.assertEqual(old["components"], new["components"])
            self.assertEqual(old["coverage"], new["coverage"])
        result = inspect(xz_deb(packed), "deb")
        self.assertEqual(result["expanded_bytes"], len(packed))
        self.assertEqual(result["spool_bytes"], len(packed))
        self.assertEqual(sum(row["name"] == "leaf" for row in result["components"]), 1)

    def test_large_compressed_package_and_physical_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "generated.deb"
            compressed = Path(directory) / "generated.xz"
            start = time.monotonic()
            leaf_size, expected, header_size, small = make_large_deb(path, compressed)
            input_size = path.stat().st_size
            self.assertGreater(input_size, 64 * MIB)
            generation_seconds = time.monotonic() - start
            compressed.unlink()
            small_cli = subprocess.run(
                [sys.executable, str(PIPELINE / "package_inventory.py"), "deb", str(path)],
                capture_output=True, timeout=20,
            )
            self.assertNotEqual(small_cli.returncode, 0)
            self.assertEqual(small_cli.stdout, b"")
            start = time.monotonic()
            result = STREAM.inspect_path(path, "deb")
            inspect_seconds = time.monotonic() - start
            rows = {row["name"]: row for row in result["components"]}
            self.assertEqual(rows["big"]["sha256"], expected)
            self.assertEqual(rows["big"]["size"], leaf_size)
            self.assertEqual(rows["big"]["offset"], header_size)
            self.assertEqual(rows["big-alias"]["physical_id"], rows["big"]["physical_id"])
            self.assertEqual(rows["nested-alias"]["physical_id"], rows["nested.asar"]["physical_id"])
            self.assertEqual(rows["small"]["sha256"], hashlib.sha256(small).hexdigest())
            self.assertEqual(rows["leaf"]["sha256"], hashlib.sha256(b"inner").hexdigest())
            self.assertEqual(sum(row["name"] == "leaf" for row in result["components"]), 1)
            self.assertGreater(result["expanded_bytes"], 64 * MIB)
            self.assertEqual(result["spool_bytes"], result["expanded_bytes"])
            self.assertLessEqual(result["work_bytes"], STREAM.Limits().work_bytes)
            self.assertEqual(len(result["coverage"]), 4)
            rss = ""
            if sys.platform.startswith("linux"):
                import resource
                rss = f" process_peak_rss_kib={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}"
            print(f"generated_input_bytes={input_size} expanded_bytes={result['expanded_bytes']} "
                  f"work_bytes={result['work_bytes']} spool_bytes={result['spool_bytes']} "
                  f"generation_seconds={generation_seconds:.3f} inspect_seconds={inspect_seconds:.3f}{rss}",
                  flush=True)

    def test_xz_bomb_partial_trailing_memory_and_disk_refusals(self):
        packed = tar("body", b"x" * (4 * MIB))
        raw = xz_deb(packed)
        for limits, reason in (
            (replace(STREAM.Limits(), expanded_bytes=MIB), "decompression limit"),
            (replace(STREAM.Limits(), disk_bytes=MIB), "spool disk limit"),
            (replace(STREAM.Limits(), decoder_memory=1), "decoder memory limit"),
        ):
            with self.assertRaisesRegex(STREAM.Rejected, reason):
                inspect(raw, "deb", limits)
        encoded = lzma.compress(tar("x", b"y"), preset=0)
        for bad in (encoded[:-1], encoded + b"junk", encoded + encoded, b"bad"):
            with self.assertRaises(STREAM.Rejected):
                inspect(ar([("debian-binary", b"2.0\n"), ("data.tar.xz", bad)]), "deb")
        with self.assertRaises(STREAM.Rejected):
            inspect(ar([("debian-binary", b"2.0\n"), ("data.tar.zst", b"unsupported")]), "deb")
        with self.assertRaises(STREAM.Rejected):
            inspect(ar([("debian-binary", b"2.0\n"), ("data.tar.gz", b"unsupported")]), "deb")
        with self.assertRaises(STREAM.Rejected):
            inspect(ar([("debian-binary", b"2.0\n"), ("data.tar", tar("x", b"y")),
                        ("data.tar.xz", encoded)]), "deb")

    def test_limits_and_cleanup_on_early_refusal(self):
        raw = xz_deb(tar("body", b"x" * (2 * MIB)))
        opened = []
        real = tempfile.TemporaryFile

        def spool(*args, **kwargs):
            file = real(*args, **kwargs)
            opened.append(file)
            return file

        with patch.object(STREAM.tempfile, "TemporaryFile", side_effect=spool):
            with self.assertRaisesRegex(STREAM.Rejected, "spool disk limit"):
                inspect(raw, "deb", replace(STREAM.Limits(), disk_bytes=MIB))
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)
        for limits, reason in ((replace(STREAM.Limits(), entries=1), "entry limit"),
                               (replace(STREAM.Limits(), work_bytes=1), "work limit"),
                               (replace(STREAM.Limits(), input_bytes=1), "input limit")):
            with self.assertRaisesRegex(STREAM.Rejected, reason):
                inspect(raw, "deb", limits)
        inventory = STREAM.StreamInventory()
        inventory.deadline = time.monotonic() - 1
        with self.assertRaisesRegex(STREAM.Rejected, "inspection deadline"):
            inventory.inspect(io.BytesIO(raw), len(raw), "deb")
        with self.assertRaises(STREAM.Rejected):
            STREAM.StreamInventory(replace(STREAM.Limits(), input_bytes=257 * MIB))

    def test_nested_depth_header_and_exact_span_limits(self):
        leaf = asar({"item": {"size": 1, "offset": "0"}}, b"x")
        outer = asar({"nested.asar": {"size": len(leaf), "offset": "0"}}, leaf)
        with self.assertRaisesRegex(STREAM.Rejected, "ASAR depth"):
            inspect(xz_deb(tar("outer.asar", outer)), "deb",
                    replace(STREAM.Limits(), depth=1))
        with self.assertRaisesRegex(STREAM.Rejected, "ASAR size"):
            inspect(outer, "asar", replace(STREAM.Limits(), header_bytes=8))
        self.assertEqual(inspect(leaf, "asar")["components"][-1]["size"], 1)
        with self.assertRaises(STREAM.Rejected):
            inspect(asar({"bad": {"size": 1, "offset": "999"}}, b"x"), "asar")
        empty = asar({"zero": {"size": 0, "offset": "0"}}, b"")
        self.assertEqual(inspect(empty, "asar")["components"][-1]["size"], 0)

    def test_malformed_tar_and_asar_rejected_and_cli_no_partial_success(self):
        archive = asar({"a": {"size": 4, "offset": "0"}, "b": {"size": 3, "offset": "2"}}, b"abcde")
        bool_alias = asar({"a": {"size": 4, "offset": "0", "executable": 1},
                           "b": {"size": 4, "offset": "0", "executable": True}}, b"abcd")
        packed = bytearray(tar("valid", b"x"))
        packed[513] = 1
        invalid = [(archive, "asar"), (bool_alias, "asar"), (bytes(packed), "tar"),
                   (tar("../outside", b"x"), "tar"), (tar("link", b"", tarfile.SYMTYPE), "tar"),
                   (asar({"bad": {"link": "other"}}, b""), "asar")]
        for data, kind in invalid:
            with self.assertRaises(STREAM.Rejected):
                inspect(data, kind)
        valid = asar({"a": {"size": 4, "offset": "0"}}, b"abcd")
        for end in range(len(valid)):
            with self.assertRaises(STREAM.Rejected):
                inspect(valid[:end], "asar")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture"
            path.write_bytes(xz_deb(tar("good", b"ok")))
            cli = [sys.executable, str(PIPELINE / "package_inventory_stream.py"), "deb", str(path)]
            process = subprocess.run(cli, capture_output=True, check=True, timeout=20)
            self.assertIn(b'"profile": "stream-xz-v1"', process.stdout)
            path.write_bytes(xz_deb(bytes(packed)))
            process = subprocess.run(cli, capture_output=True, timeout=20)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(process.stdout, b"")


if __name__ == "__main__":
    unittest.main()
