import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))
from js_structure import exact_span, Incomplete


class JavaScriptStructure(unittest.TestCase):
    def test_tool_ranges_are_bound_to_exact_bytes(self):
        raw = "é body: example".encode()
        start = raw.index(b"body")
        row = {"range": {"byteOffset": {"start": start, "end": len(raw)}},
               "text": "body: example"}
        self.assertEqual(exact_span(row, raw), {"offset": start, "length": 13})
        with self.assertRaises(Incomplete):
            exact_span({**row, "text": "wrong"}, raw)
        with self.assertRaises(Incomplete):
            exact_span({**row, "range": {"byteOffset": {"start": -1, "end": len(raw)}}}, raw)


if __name__ == "__main__":
    unittest.main()
