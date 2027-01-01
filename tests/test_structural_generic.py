"""The frozen analyzer's bounds and refusal semantics, with authored bytes only."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).parent


class GenericStructuralTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        shutil.copyfile(ROOT / "structural-generic/analyzer.py", root / "analyzer.py")
        shutil.copyfile(ROOT / "structural-capture/capture.py", root / "capture.py")
        spec = importlib.util.spec_from_file_location("generic_structural_analyzer", root / "analyzer.py")
        cls.a = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.a)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def sample(self):
        functions = {"main": (0x1000, 6), "helper": (0x1006, 1)}
        data = bytes.fromhex("e801000000c3c3")
        section = (0, 1, 6, 0x1000, 0, len(data), 0, 0, 1, 0)
        raw = (b"\nDisassembly of section spycanary_text:\n"
               b"\n0000000000001000 <main>:\n"
               b"  1000: e8 01 00 00 00       call 1006 <helper>\n"
               b"  1005: c3                   ret\n"
               b"\n0000000000001006 <helper>:\n"
               b"  1006: c3                   ret\n")
        return bytes(data), section, functions, raw

    def test_exact_bytes_and_address_coverage(self):
        data, code, functions, raw = self.sample()
        graph, count = self.a.parse_code(raw, data, code, functions)
        self.assertEqual(count, 3)
        result = self.a.reach(functions, graph, set(), {})
        self.assertEqual(result["reachable_functions"], 2)
        self.assertEqual(result["reachable_classes"], [])

    def test_parser_does_not_accept_truncated_or_inexact_evidence(self):
        data, code, functions, raw = self.sample()
        changed = [
            raw[:-1], raw.replace(b"1005: c3", b"1004: c3"),
            raw.replace(b"e8 01 00 00 00", b"e8 00 00 00 00"),
            raw.replace(b"call 1006 <helper>", b"call *%rax"),
            raw.replace(b"call 1006 <helper>", b"jmp 1006 <helper>"),
            raw.replace(b"call 1006 <helper>", b"call 1007 <helper>"),
            raw.replace(b"1006 <helper>:\n", b"1006 <other>:\n"),
            raw.replace(b"1005: c3                   ret\n", b""),
            raw + b"1007: c3 ret\n",
        ]
        for item in changed:
            with self.subTest(), self.assertRaises(self.a.capture.Refusal):
                self.a.parse_code(item, data, code, functions)

    def test_external_class_mapping_requires_exact_addr_import_and_known_api(self):
        functions = {"main": (0x1000, 1)}
        graph = {"main": {"calls": [(0x2000, "puts@plt")]}}
        self.assertEqual(self.a.reach(functions, graph, {"puts"}, {"puts@plt": 0x2000})
                         ["reachable_classes"], ["console_output"])
        for imports, symbols in ((set(), {"puts@plt": 0x2000}),
                                 ({"puts"}, {"puts@plt": 0x2001}),
                                 ({"puts"}, {})):
            with self.subTest(), self.assertRaises(self.a.capture.Refusal):
                self.a.reach(functions, graph, imports, symbols)
        graph["main"]["calls"] = [(0x2000, "unknown@plt")]
        with self.assertRaises(self.a.capture.Refusal):
            self.a.reach(functions, graph, {"unknown"}, {"unknown@plt": 0x2000})
        graph["main"]["calls"] = [(0x1000, "main")]
        with self.assertRaises(self.a.capture.Refusal):
            self.a.reach(functions, graph, set(), {})

    def test_incomplete_pair_withholds_delta(self):
        with mock.patch.object(self.a, "inspect", side_effect=self.a.capture.Refusal("unsupported")):
            result = self.a.compare(Path("before"), Path("after"))
        self.assertEqual(result["status"], "incomplete_or_refused")
        self.assertIsNone(result["reachable_delta"])
        self.assertEqual(result["data_transfer"], "not_established")
        for raw in (b"", b"\x7fELF" + b"\x00" * 100):
            with self.assertRaises(self.a.capture.Refusal):
                self.a.elf(raw)


if __name__ == "__main__":
    unittest.main()
