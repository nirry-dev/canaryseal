"""Tests for canaryseal.memorization."""

from __future__ import annotations

import json
import math
import pathlib
import random
import tempfile
import unittest

from canaryseal.memorization import (
    check_memorization_gap,
    load_logprob_items,
    min_k_percent_score,
    paired_bootstrap_gap,
)


class MemorizationTests(unittest.TestCase):
    def test_min_k_percent_score_exact(self) -> None:
        # 5 tokens, k=40% -> ceil(2.0) = 2 lowest: -10.0 and -6.0 -> mean = -8.0
        self.assertAlmostEqual(min_k_percent_score([-1.0, -10.0, -2.0, -6.0, -0.5], k_percent=40.0), -8.0)
        # k=100% -> full mean
        self.assertAlmostEqual(min_k_percent_score([-1.0, -3.0], k_percent=100.0), -2.0)
        # Small k still picks at least 1 token.
        self.assertAlmostEqual(min_k_percent_score([-1.0, -9.0, -2.0], k_percent=1.0), -9.0)

        with self.assertRaises(ValueError):
            min_k_percent_score([])
        with self.assertRaises(ValueError):
            min_k_percent_score([-1.0, math.nan])
        with self.assertRaises(ValueError):
            min_k_percent_score([-1.0], k_percent=0.0)
        with self.assertRaises(ValueError):
            min_k_percent_score([-1.0], k_percent=101.0)

    def test_flags_synthetic_public_memorization(self) -> None:
        rng = random.Random(42)
        # Public split has much less-negative tail logprobs (memorized).
        public_items = [[rng.gauss(-0.6, 0.25) for _ in range(25)] for _ in range(40)]
        private_items = [[rng.gauss(-2.6, 0.35) for _ in range(25)] for _ in range(40)]

        res = check_memorization_gap(public_items, private_items, k_percent=20.0, n_bootstrap=2000, seed=7)
        self.assertEqual(res["mode"], "paired")
        self.assertTrue(res["suspicious"])
        self.assertFalse(res["ok"])
        self.assertGreater(res["gap_mean"], 1.0)
        self.assertGreater(res["ci_low"], 0.0)
        self.assertLess(res["p_value_one_sided"], 0.01)

    def test_clean_identical_distribution_is_not_flagged(self) -> None:
        rng = random.Random(99)
        public_items = [[rng.gauss(-2.2, 0.4) for _ in range(25)] for _ in range(40)]
        private_items = [[rng.gauss(-2.2, 0.4) for _ in range(25)] for _ in range(40)]

        res = check_memorization_gap(public_items, private_items, k_percent=20.0, n_bootstrap=2000, seed=11)
        self.assertFalse(res["suspicious"])
        self.assertTrue(res["ok"])
        self.assertGreater(res["p_value_one_sided"], 0.05)

    def test_unpaired_and_mismatched_paired_validation(self) -> None:
        with self.assertRaises(ValueError):
            paired_bootstrap_gap([-1.0, -2.0], [-1.5])

        rng = random.Random(7)
        pub = [[rng.gauss(-0.5, 0.2) for _ in range(15)] for _ in range(30)]
        priv = [[rng.gauss(-2.5, 0.3) for _ in range(15)] for _ in range(18)]
        res = check_memorization_gap(pub, priv, k_percent=20.0, n_bootstrap=1000, seed=3)
        self.assertEqual(res["mode"], "unpaired")
        self.assertTrue(res["suspicious"])

    def test_determinism_and_load_logprob_items(self) -> None:
        pub = [[-1.0, -2.0, -3.0], [-1.2, -2.2, -3.2], [-0.8, -1.8, -2.8]]
        priv = [[-2.0, -3.0, -4.0], [-2.1, -3.1, -4.1], [-1.9, -2.9, -3.9]]
        r1 = check_memorization_gap(pub, priv, n_bootstrap=500, seed=123)
        r2 = check_memorization_gap(pub, priv, n_bootstrap=500, seed=123)
        self.assertEqual(r1, r2)

        with tempfile.TemporaryDirectory() as tmp:
            p_json = pathlib.Path(tmp) / "lp.json"
            p_json.write_text(json.dumps([{"logprobs": [-1.0, -2.0]}, [-3.0, -4.0]]), encoding="utf-8")
            self.assertEqual(load_logprob_items(p_json), [[-1.0, -2.0], [-3.0, -4.0]])

            p_jsonl = pathlib.Path(tmp) / "lp.jsonl"
            p_jsonl.write_text('{"logprobs": [-1.5, -2.5]}\n[-0.5, -3.5]\n', encoding="utf-8")
            self.assertEqual(load_logprob_items(p_jsonl), [[-1.5, -2.5], [-0.5, -3.5]])


if __name__ == "__main__":
    unittest.main()
