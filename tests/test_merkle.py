"""Tests for canaryseal.merkle."""

from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest

from canaryseal.merkle import (
    GENESIS,
    PUBLIC_MANIFEST_KEYS,
    append_chain_record,
    canonical,
    compute_directory_merkle,
    seal_holdout,
    seal_record,
    verify_chain,
    verify_holdout_seal,
    verify_manifest_chain,
)


class MerkleTests(unittest.TestCase):
    def test_seal_holdout_manifest_schema_and_zero_filename_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            holdout = pathlib.Path(tmp) / "holdout"
            (holdout / "secret_subdir").mkdir(parents=True)
            secret_name = "ultra_secret_task_042.py"
            secret_body = "TOP_SECRET_ASSERTION_VALUE = 987654321\n"
            (holdout / "secret_subdir" / secret_name).write_text(secret_body, encoding="utf-8")
            (holdout / "another_hidden.json").write_text('{"answer": "omega"}\n', encoding="utf-8")

            manifest = seal_holdout(holdout, created_utc="2026-12-29T16:00:00Z")
            self.assertEqual(set(manifest.keys()), set(PUBLIC_MANIFEST_KEYS))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["file_count"], 2)
            self.assertEqual(manifest["created_utc"], "2026-12-29T16:00:00Z")
            self.assertEqual(len(manifest["merkle_root"]), 64)
            self.assertEqual(len(manifest["seal_chain"]), 1)

            # ZERO private filenames, paths, or file contents in serialized manifest!
            blob = json.dumps(manifest)
            self.assertNotIn("secret_subdir", blob)
            self.assertNotIn(secret_name, blob)
            self.assertNotIn("another_hidden", blob)
            self.assertNotIn("TOP_SECRET_ASSERTION_VALUE", blob)
            self.assertNotIn("omega", blob)

            check = verify_holdout_seal(holdout, manifest)
            self.assertTrue(check["ok"])
            self.assertTrue(check["merkle_match"])
            self.assertTrue(check["chain_ok"])

    def test_one_byte_edit_and_rename_change_merkle_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            holdout = pathlib.Path(tmp) / "holdout"
            holdout.mkdir()
            f = holdout / "item.txt"
            f.write_bytes(b"hello world")

            manifest = seal_holdout(holdout, created_utc="2026-12-29T16:00:00Z")
            orig_root = manifest["merkle_root"]

            # Flip 1 byte.
            f.write_bytes(b"hello worle")
            tamper_check = verify_holdout_seal(holdout, manifest)
            self.assertFalse(tamper_check["ok"])
            self.assertFalse(tamper_check["merkle_match"])
            self.assertNotEqual(tamper_check["computed_root"], orig_root)

            # Restore bytes, then rename file.
            f.write_bytes(b"hello world")
            f.rename(holdout / "renamed.txt")
            rename_check = verify_holdout_seal(holdout, manifest)
            self.assertFalse(rename_check["ok"])
            self.assertNotEqual(rename_check["computed_root"], orig_root)

    def test_sealedlog_compatible_hash_chain_and_hmac(self) -> None:
        entry0 = {"event": "holdout_sealed", "merkle_root": "a" * 64, "file_count": 1, "total_bytes": 5}
        expected_pre = canonical({"seq": 0, "ts": "2026-12-29T00:00:00Z", "prev": GENESIS, "entry": entry0}).encode("utf-8")
        expected_seal = hashlib.sha256(expected_pre).hexdigest()
        self.assertEqual(seal_record(0, "2026-12-29T00:00:00Z", GENESIS, entry0), expected_seal)

        chain = append_chain_record([], entry0, ts="2026-12-29T00:00:00Z")
        chain = append_chain_record(chain, {"event": "reverified"}, ts="2026-12-29T01:00:00Z")
        self.assertEqual(chain[0]["prev"], GENESIS)
        self.assertEqual(chain[1]["prev"], chain[0]["seal"])
        self.assertTrue(verify_chain(chain).ok)

        # Tamper with record 0 entry.
        bad_chain = [dict(chain[0]), dict(chain[1])]
        bad_chain[0]["entry"] = {"event": "forged"}
        v_bad = verify_chain(bad_chain)
        self.assertFalse(v_bad.ok)
        self.assertEqual(v_bad.broken_seq, 0)

        # Tamper with prev link.
        bad_link = [dict(chain[0]), dict(chain[1])]
        bad_link[1]["prev"] = "0" * 64
        v_link = verify_chain(bad_link)
        self.assertFalse(v_link.ok)
        self.assertEqual(v_link.broken_seq, 1)

        # Keyed HMAC chain.
        hmac_chain = append_chain_record([], entry0, ts="2026-12-29T00:00:00Z", key="lab-key")
        self.assertTrue(verify_chain(hmac_chain, key="lab-key").ok)
        self.assertFalse(verify_chain(hmac_chain, key="wrong-key").ok)
        self.assertFalse(verify_chain(hmac_chain).ok)

    def test_append_to_previous_manifest_and_extra_key_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            holdout = pathlib.Path(tmp) / "holdout"
            holdout.mkdir()
            (holdout / "a.txt").write_bytes(b"v1")
            m1 = seal_holdout(holdout, created_utc="2026-12-29T00:00:00Z")

            (holdout / "a.txt").write_bytes(b"v2")
            m2 = seal_holdout(holdout, previous_manifest=m1, created_utc="2026-12-29T01:00:00Z")
            self.assertEqual(len(m2["seal_chain"]), 2)
            self.assertTrue(verify_holdout_seal(holdout, m2)["ok"])

            leaky = dict(m2)
            leaky["private_files"] = ["a.txt"]
            res = verify_manifest_chain(leaky)
            self.assertFalse(res["ok"])
            self.assertTrue(any("unexpected_public_keys" in e for e in res["errors"]))

    def test_empty_directory_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "empty"
            empty.mkdir()
            r1, c1, b1 = compute_directory_merkle(empty)
            r2, c2, b2 = compute_directory_merkle(empty)
            self.assertEqual((r1, c1, b1), (r2, c2, b2))
            self.assertEqual(c1, 0)
            self.assertEqual(b1, 0)


if __name__ == "__main__":
    unittest.main()
