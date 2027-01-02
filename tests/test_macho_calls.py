"""Bounded normalization and format controls for the optional Mach-O route."""
import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))
import macho_calls


class MachoCalls(unittest.TestCase):
    def test_import_presence_is_distinct_from_annotated_branch(self):
        output = b"""sample:
(__TEXT,__text) section
100000460:	bl	0x1000004f0 ; symbol stub for: _alpha
100000464:	add	x0, x0, #12 ; literal pool for: "private synthetic literal"

SYMBOL TABLE:
0000000000000000         *UND* _alpha
0000000000000000         *UND* _beta
"""
        self.assertEqual(macho_calls.normalize(output), [
            {"symbol": "_alpha", "direct_stub_branches": 1},
            {"symbol": "_beta", "direct_stub_branches": 0},
        ])
        with self.assertRaises(macho_calls.Incomplete):
            macho_calls.normalize(output.replace(b"stub for: _alpha", b"stub for: _unknown"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "truncated"
            path.write_bytes(macho_calls.MAGIC)
            self.assertFalse(macho_calls.supported(path))
