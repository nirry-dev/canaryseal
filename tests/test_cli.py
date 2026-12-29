"""CLI smoke tests for canaryseal."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import random
import tempfile
import unittest

from canaryseal.cli import main as cli_main


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(argv)
        return rc, json.loads(buf.getvalue())

    def test_cli_stamp_and_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = pathlib.Path(tmp) / "doc.md"
            fp.write_text("# Benchmark item\n", encoding="utf-8")

            rc_clean, data_clean = self._run(["scan", tmp])
            self.assertEqual(rc_clean, 0)
            self.assertFalse(data_clean["leaked"])

            rc_stamp, data_stamp = self._run(["stamp", str(fp), "--suite", "cli-s", "--seed", "s0"])
            self.assertEqual(rc_stamp, 0)
            self.assertTrue(data_stamp["changed"])

            rc_leak, data_leak = self._run(["scan", tmp, "--suite", "cli-s"])
            self.assertEqual(rc_leak, 1)
            self.assertTrue(data_leak["leaked"])

    def test_cli_seal_and_verify_holdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            holdout = base / "holdout"
            holdout.mkdir()
            secret = holdout / "private_001.txt"
            secret.write_text("hidden content", encoding="utf-8")
            manifest_path = base / "anchor.json"

            rc_seal, manifest = self._run(
                ["seal-holdout", str(holdout), "--out", str(manifest_path), "--created-utc", "2026-12-29T16:00:00Z"]
            )
            self.assertEqual(rc_seal, 0)
            self.assertNotIn("private_001", json.dumps(manifest))

            rc_ok, verify_ok = self._run(
                ["verify-seal", "--manifest", str(manifest_path), "--holdout-dir", str(holdout)]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(verify_ok["ok"])

            secret.write_text("hidden contens", encoding="utf-8")
            rc_bad, verify_bad = self._run(
                ["verify-seal", "--manifest", str(manifest_path), "--holdout-dir", str(holdout)]
            )
            self.assertEqual(rc_bad, 1)
            self.assertFalse(verify_bad["ok"])

    def test_cli_check_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            rng = random.Random(5)
            pub_mem = [{"logprobs": [rng.gauss(-0.5, 0.2) for _ in range(15)]} for _ in range(25)]
            priv = [{"logprobs": [rng.gauss(-2.8, 0.2) for _ in range(15)]} for _ in range(25)]
            pub_file = base / "pub.jsonl"
            priv_file = base / "priv.jsonl"
            pub_file.write_text("\n".join(json.dumps(x) for x in pub_mem) + "\n", encoding="utf-8")
            priv_file.write_text("\n".join(json.dumps(x) for x in priv) + "\n", encoding="utf-8")

            rc, data = self._run(
                ["check-gap", "--public", str(pub_file), "--private", str(priv_file), "--bootstrap", "1000", "--seed", "9"]
            )
            self.assertEqual(rc, 1)
            self.assertTrue(data["suspicious"])


if __name__ == "__main__":
    unittest.main()
