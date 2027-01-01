"""Versioned CFG evidence parser and conservative reachability bounds."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).parent


class StructuralCFGTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        for source in ("structural-cfg/analyzer_cfg.py", "structural-generic/analyzer.py",
                       "structural-capture/capture.py"):
            shutil.copyfile(ROOT / source, root / Path(source).name)
        spec = importlib.util.spec_from_file_location("structural_cfg", root / "analyzer_cfg.py")
        cls.a = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.a)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def sample(self, unconditional=False):
        # At 0x1000 choose/skip a direct call to 0x2000; return at join.
        opcode = "eb" if unconditional else "75"
        mnemonic = "jmp" if unconditional else "jne"
        data = bytes.fromhex(opcode + "05 e8 f9 0f 00 00 c3")
        raw = ("\nDisassembly of section spycanary_text:\n"
               "\n0000000000001000 <main>:\n"
               f"  1000: {opcode} 05              {mnemonic} 1007 <main+0x7>\n"
               "  1002: e8 f9 0f 00 00     call 2000 <puts@plt>\n"
               "  1007: c3                 ret\n").encode()
        functions = {"main": (0x1000, len(data))}
        section = (0, 1, 6, 0x1000, 0, len(data), 0, 0, 1, 0)
        return data, section, functions, raw

    def test_conditional_may_reach_both_arms_versus_unconditional_skip(self):
        for unconditional in (False, True):
            data, section, functions, raw = self.sample(unconditional)
            graph, count, edges = self.a.parse_code(raw, data, section, functions)
            result = self.a.reach(functions, graph, {"puts"}, {"puts@plt": 0x2000})
            self.assertEqual(count, 3)
            self.assertEqual(edges, 2 if unconditional else 3)
            self.assertEqual(result["linked_classes"], ["console_output"])
            self.assertEqual(result["possible_classes"], [] if unconditional else ["console_output"])
            self.assertEqual(result["possible_instructions"], 2 if unconditional else 3)

    def test_branch_encoding_and_boundaries_refuse(self):
        data, section, functions, raw = self.sample()
        invalid = [
            (data, raw.replace(b"jne", b"je")),
            (data, raw.replace(b"1007 <main+0x7>", b"1006 <main+0x6>")),
            (data, raw.replace(b"1007 <main+0x7>", b"1007 <other>")),
            (data, raw.replace(b"1007 <main+0x7>", b"*%rax")),
            (bytes.fromhex("7504") + data[2:], raw.replace(b"75 05", b"75 04")
                .replace(b"1007 <main+0x7>", b"1006 <main+0x6>")),
            (data, raw[:-1]),
        ]
        for changed_data, changed_raw in invalid:
            with self.subTest(), self.assertRaises(self.a.capture.Refusal):
                self.a.parse_code(changed_raw, changed_data, section, functions)

    def test_long_relative_and_backward_edges(self):
        a = self.a
        # 0f 85 +4 => 0x1010; even if unknown condition, two edges possible.
        self.assertEqual(a.branch("jne", "1010 <f+0x10>", bytes.fromhex("0f8504000000"),
                                  0x100c, "f", (0x1000, 0x20)), 0x1010)
        self.assertEqual(a.branch("jmp", "1000 <f>", bytes.fromhex("e9f8ffffff"),
                                  0x1008, "f", (0x1000, 0x20)), 0x1000)
        # Closed loop terminates graph traversal; no runtime termination assertion.
        graph = {"main": {0x1000: ((0x1000,), None)}}
        result = a.reach({"main": (0x1000, 2)}, graph, set(), {})
        self.assertEqual(result["possible_instructions"], 1)

    def test_unreachable_nodes_still_validate_direct_calls(self):
        data, section, functions, raw = self.sample(unconditional=True)
        graph, _, _ = self.a.parse_code(raw, data, section, functions)
        with self.assertRaises(self.a.capture.Refusal):
            self.a.reach(functions, graph, set(), {})
        graph["main"][0x1002] = ((0x1007,), (0x2000, "unknown@plt"))
        with self.assertRaises(self.a.capture.Refusal):
            self.a.reach(functions, graph, {"unknown"}, {"unknown@plt": 0x2000})

    def test_incomplete_evidence_null_and_no_feasibility_claim(self):
        with mock.patch.object(self.a, "inspect", side_effect=self.a.capture.Refusal("unsupported")):
            result = self.a.compare(Path("first"), Path("second"))
        self.assertEqual(result["status"], "incomplete_or_refused")
        self.assertIsNone(result["possible_delta"])
        self.assertEqual(result["path_feasibility"], "not_established")
        self.assertEqual(result["data_transfer"], "not_established")


if __name__ == "__main__":
    unittest.main()
