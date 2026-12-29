"""Regression tests for canaryseal 0.1.1 review fixes."""

from __future__ import annotations

import hmac
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from canaryseal import __version__
from canaryseal.canary import generate_canary, scan_path, stamp_directory, stamp_file, stamp_jsonl_text
from canaryseal.cli import main as cli_main
from canaryseal.memorization import paired_bootstrap_gap, unpaired_bootstrap_gap
from canaryseal.merkle import (
    compute_directory_merkle,
    seal_holdout,
    verify_chain,
    verify_manifest_chain,
)


def _create_windows_junction(link: pathlib.Path, target: pathlib.Path) -> bool:
    if os.name != "nt":
        return False
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode == 0


class TestCanarysealReviewFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.canary = generate_canary("review", seed="s1", index=0)

    def tearDown(self):
        self.tmp.cleanup()

    def test_merkle_rejects_invalid_counts_created_utc_and_previous_manifest(self):
        holdout = self.root / "holdout"
        holdout.mkdir()
        (holdout / "item.txt").write_text("data\n", encoding="utf-8")

        manifest = seal_holdout(holdout, created_utc="2026-12-29T00:00:00Z")
        self.assertTrue(verify_manifest_chain(manifest)["ok"])

        for field, bad_vals in (
            ("file_count", [True, False, -1, 1.0, "1"]),
            ("total_bytes", [True, False, -5, 5.0, "5"]),
            ("created_utc", ["", "   ", None, 123]),
            ("schema_version", [True, "1", 2]),
        ):
            for bad in bad_vals:
                with self.subTest(field=field, bad=bad):
                    m = dict(manifest)
                    m[field] = bad
                    res = verify_manifest_chain(m)
                    self.assertFalse(res["ok"])

        with self.assertRaises(ValueError):
            seal_holdout(holdout, previous_manifest=["not", "a", "dict"])  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            seal_holdout(holdout, created_utc="   ")

    def test_verify_chain_uses_compare_digest_and_handles_non_ascii_seal(self):
        holdout = self.root / "holdout"
        holdout.mkdir()
        (holdout / "a.txt").write_text("hello\n", encoding="utf-8")
        manifest = seal_holdout(holdout, created_utc="2026-12-29T00:00:00Z")
        chain = manifest["seal_chain"]

        with mock.patch("canaryseal.merkle.hmac.compare_digest", wraps=hmac.compare_digest) as spy:
            res = verify_chain(chain)
            self.assertTrue(res.ok)
            self.assertTrue(spy.called)

        bad_chain = [dict(chain[0], seal="bad-\u2603")]
        res_bad = verify_chain(bad_chain)
        self.assertFalse(res_bad.ok)
        self.assertIn("tampered", res_bad.reason or "")

    def test_stamp_jsonl_text_preserves_unicode_line_separators(self):
        text = '{"text":"hello\\u2028world"}\n{"text":"a\u2028b\u2029c"}\n'
        updated, changed = stamp_jsonl_text(text, self.canary)
        self.assertTrue(changed)
        out_lines = [ln for ln in updated.split("\n") if ln]
        self.assertEqual(len(out_lines), 2)
        obj1 = json.loads(out_lines[0])
        obj2 = json.loads(out_lines[1])
        self.assertEqual(obj1["_canary"], self.canary)
        self.assertEqual(obj2["_canary"], self.canary)
        self.assertIn("\u2028", obj2["text"])
        self.assertIn("\u2029", obj2["text"])

    def test_stamp_file_preserves_lf_on_windows(self):
        fpath = self.root / "sample.py"
        with fpath.open("w", encoding="utf-8", newline="") as fh:
            fh.write("x = 1\ny = 2\n")
        self.assertTrue(stamp_file(fpath, self.canary))
        raw = fpath.read_bytes()
        self.assertNotIn(b"\r\n", raw)
        self.assertIn(self.canary.encode("utf-8"), raw)

    def test_reparse_point_detection_in_merkle_stamp_and_scan(self):
        d = self.root / "tree"
        d.mkdir()
        (d / "ok.txt").write_text("clean\n", encoding="utf-8")

        with mock.patch("canaryseal.merkle._is_symlink_or_junction", side_effect=lambda p: pathlib.Path(p).name == "tree"):
            with self.assertRaises(ValueError):
                compute_directory_merkle(d)

        with mock.patch("canaryseal.canary._is_symlink_or_junction", side_effect=lambda p: pathlib.Path(p).name == "tree"):
            with self.assertRaises(ValueError):
                stamp_directory(d, self.canary)
            with self.assertRaises(ValueError):
                scan_path(d)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction test")
    def test_windows_junction_rejected_or_skipped(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text(f"leak {self.canary}\n", encoding="utf-8")
        unstamped = outside / "unstamped.txt"
        unstamped.write_text("clean\n", encoding="utf-8")

        holdout = self.root / "holdout"
        holdout.mkdir()
        (holdout / "ok.txt").write_text("normal\n", encoding="utf-8")
        junc = holdout / "link_out"
        if not _create_windows_junction(junc, outside):
            self.skipTest("mklink /J unavailable in this environment")

        with self.assertRaises(ValueError):
            compute_directory_merkle(holdout)

        scan_top = scan_path(holdout)
        self.assertTrue(scan_top["ok"])
        self.assertEqual(scan_top["match_count"], 0)

        with self.assertRaises(ValueError):
            scan_path(junc)

        stamp_res = stamp_directory(holdout, self.canary)
        self.assertIn("ok.txt", stamp_res["stamped_files"])
        self.assertNotIn(self.canary, unstamped.read_text(encoding="utf-8"))

    def test_bootstrap_rejects_non_finite_min_effect(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    paired_bootstrap_gap([0.1, 0.2], [0.0, 0.1], n_bootstrap=50, min_effect=bad)
                with self.assertRaises(ValueError):
                    unpaired_bootstrap_gap([0.1, 0.2], [0.0, 0.1], n_bootstrap=50, min_effect=bad)

    def test_cli_handles_unicode_decode_error_and_os_error_exit_2(self):
        bad_file = self.root / "bad.json"
        bad_file.write_bytes(b"\xff\xfe\x80")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["verify-seal", "--manifest", str(bad_file)])
        self.assertEqual(rc, 2)
        self.assertFalse(json.loads(buf.getvalue())["ok"])

        buf2 = io.StringIO()
        with mock.patch("canaryseal.cli.scan_path", side_effect=PermissionError("denied")), redirect_stdout(buf2):
            rc2 = cli_main(["scan", str(self.root)])
        self.assertEqual(rc2, 2)
        self.assertFalse(json.loads(buf2.getvalue())["ok"])

    def test_cli_version_flag(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, buf.getvalue())
        self.assertIn("canaryseal", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
