"""Tests for canaryseal.canary."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from canaryseal.canary import (
    generate_canary,
    is_valid_canary,
    scan_jsonl,
    scan_path,
    scan_text,
    stamp_directory,
    stamp_file,
    stamp_text,
)


class CanaryTests(unittest.TestCase):
    def test_generate_canary_is_deterministic_and_valid(self) -> None:
        c1 = generate_canary("study-01", seed="freeze-v1", index=0)
        c2 = generate_canary("study-01", seed="freeze-v1", index=0)
        c3 = generate_canary("study-01", seed="freeze-v1", index=1)
        self.assertEqual(c1, c2)
        self.assertNotEqual(c1, c3)
        self.assertTrue(c1.startswith("NIRRY-CANARY-study-01-"))
        self.assertTrue(is_valid_canary(c1))
        self.assertFalse(is_valid_canary("NOT-A-CANARY"))

        with self.assertRaises(ValueError):
            generate_canary("bad suite with spaces")
        with self.assertRaises(ValueError):
            generate_canary("ok", index=-1)

    def test_stamp_text_is_idempotent_and_preserves_shebang_and_encoding(self) -> None:
        canary = generate_canary("suite-a", seed="s1")
        py_src = "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nprint('hi')\n"
        stamped, changed = stamp_text(py_src, canary, suffix=".py")
        self.assertTrue(changed)
        lines = stamped.splitlines()
        self.assertEqual(lines[0], "#!/usr/bin/env python3")
        self.assertEqual(lines[1], "# -*- coding: utf-8 -*-")
        self.assertIn(canary, lines[2])

        # Idempotent second pass.
        stamped_again, changed_again = stamp_text(stamped, canary, suffix=".py")
        self.assertFalse(changed_again)
        self.assertEqual(stamped_again, stamped)

        md_src = "# Title\nBody\n"
        md_stamped, md_changed = stamp_text(md_src, canary, suffix=".md")
        self.assertTrue(md_changed)
        self.assertTrue(md_stamped.startswith(f"<!-- canary: {canary} -->"))

        js_src = "export const x = 1;\n"
        js_stamped, js_changed = stamp_text(js_src, canary, suffix=".js")
        self.assertTrue(js_changed)
        self.assertTrue(js_stamped.startswith(f"// canary: {canary}"))

    def test_stamp_json_and_jsonl_idempotent(self) -> None:
        canary = generate_canary("suite-j", seed="s2")
        j_src = '{"task": "t1"}\n'
        j_out, j_changed = stamp_text(j_src, canary, suffix=".json")
        self.assertTrue(j_changed)
        self.assertEqual(json.loads(j_out)["_canary"], canary)
        j_out2, j_changed2 = stamp_text(j_out, canary, suffix=".json")
        self.assertFalse(j_changed2)
        self.assertEqual(j_out2, j_out)

        jl_src = '{"id": 1}\n{"id": 2}\n'
        jl_out, jl_changed = stamp_text(jl_src, canary, suffix=".jsonl")
        self.assertTrue(jl_changed)
        for line in jl_out.splitlines():
            self.assertEqual(json.loads(line)["_canary"], canary)
        jl_out2, jl_changed2 = stamp_text(jl_out, canary, suffix=".jsonl")
        self.assertFalse(jl_changed2)
        self.assertEqual(jl_out2, jl_out)

    def test_stamp_directory_and_scan_detects_leaks(self) -> None:
        canary = generate_canary("s01", seed="alpha")
        other = generate_canary("other-suite", seed="beta")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "suite"
            root.mkdir()
            (root / "task.py").write_text("x = 1\n", encoding="utf-8")
            (root / "notes.md").write_text("Hello\n", encoding="utf-8")
            (root / "blob.bin").write_bytes(b"\x00\x01\x02\x03")

            res1 = stamp_directory(root, canary)
            self.assertEqual(res1["stamped_count"], 2)
            self.assertEqual(res1["skipped_count"], 1)

            res2 = stamp_directory(root, canary)
            self.assertEqual(res2["stamped_count"], 0)
            self.assertEqual(res2["already_stamped_count"], 2)

            # Scan finds stamped canary and respects filters.
            scan_all = scan_path(root)
            self.assertTrue(scan_all["leaked"])
            self.assertFalse(scan_all["ok"])
            self.assertEqual(scan_all["match_count"], 2)

            scan_miss = scan_path(root, known_canaries=[other])
            self.assertFalse(scan_miss["leaked"])
            self.assertTrue(scan_miss["ok"])

            scan_suite_hit = scan_path(root, suite="s01")
            self.assertEqual(scan_suite_hit["match_count"], 2)
            scan_suite_miss = scan_path(root, suite="other-suite")
            self.assertEqual(scan_suite_miss["match_count"], 0)

    def test_scan_jsonl_catches_nested_and_malformed_lines(self) -> None:
        canary = generate_canary("leak-test", seed="x")
        with tempfile.TemporaryDirectory() as tmp:
            jl = pathlib.Path(tmp) / "transcript.jsonl"
            lines = [
                json.dumps({"role": "user", "content": "clean prompt"}),
                json.dumps({"role": "assistant", "meta": {"nested": [f"echo {canary}"]}}),
                f"{{not valid json but contains {canary}}}",
            ]
            jl.write_text("\n".join(lines) + "\n", encoding="utf-8")
            matches = scan_jsonl(jl)
            self.assertEqual(len(matches), 2)
            self.assertEqual({m.line for m in matches}, {2, 3})

    def test_stamp_file_and_scan_text(self) -> None:
        canary = generate_canary("unit", seed="1")
        with tempfile.TemporaryDirectory() as tmp:
            fp = pathlib.Path(tmp) / "a.txt"
            fp.write_text("line\n", encoding="utf-8")
            self.assertTrue(stamp_file(fp, canary))
            self.assertFalse(stamp_file(fp, canary))
            self.assertEqual(len(scan_text(fp.read_text(encoding="utf-8"))), 1)


if __name__ == "__main__":
    unittest.main()
