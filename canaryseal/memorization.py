"""Min-k% logprob scoring and bootstrap memorization-gap testing.

Implements Min-K% Prob (mean log-probability of the ``k%`` lowest-probability
tokens per item) and deterministic bootstrap confidence intervals / p-values
comparing a public split against a private holdout split. A significantly higher
(less negative) public min-k% mean flags potential training-set memorization.
"""

from __future__ import annotations

import json
import math
import pathlib
import random
from typing import Any, Dict, List, Optional, Sequence

__all__ = [
    "min_k_percent_score",
    "paired_bootstrap_gap",
    "unpaired_bootstrap_gap",
    "check_memorization_gap",
    "load_logprob_items",
]


def _validate_finite_list(values: Sequence[float], label: str) -> List[float]:
    if not values:
        raise ValueError(f"{label} must be non-empty")
    out: List[float] = []
    for idx, v in enumerate(values):
        fv = float(v)
        if not math.isfinite(fv):
            raise ValueError(f"{label}[{idx}] must be finite, got {v!r}")
        out.append(fv)
    return out


def _mean(values: Sequence[float]) -> float:
    return math.fsum(values) / float(len(values))


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        raise ValueError("cannot compute percentile of empty sequence")
    if q <= 0.0:
        return sorted_vals[0]
    if q >= 1.0:
        return sorted_vals[-1]
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def min_k_percent_score(logprobs: Sequence[float], k_percent: float = 20.0) -> float:
    """Compute the mean of the lowest ``k_percent`` token log-probabilities.

    Less negative scores indicate the model found even the least-probable
    tokens surprisingly likely (higher memorization likelihood).
    """
    vals = _validate_finite_list(logprobs, "logprobs")
    if not (0.0 < k_percent <= 100.0):
        raise ValueError(f"k_percent must be in (0, 100], got {k_percent}")
    m = max(1, int(math.ceil(len(vals) * (k_percent / 100.0))))
    lowest = sorted(vals)[:m]
    return _mean(lowest)


def paired_bootstrap_gap(
    public_scores: Sequence[float],
    private_scores: Sequence[float],
    *,
    n_bootstrap: int = 5000,
    alpha: float = 0.05,
    min_effect: float = 0.0,
    seed: int = 0,
) -> Dict[str, Any]:
    """Paired bootstrap CI and null-centered p-values for ``mean(public - private)``."""
    pub = _validate_finite_list(public_scores, "public_scores")
    priv = _validate_finite_list(private_scores, "private_scores")
    if len(pub) != len(priv):
        raise ValueError(
            f"paired bootstrap requires equal lengths, got len(public)={len(pub)} and len(private)={len(priv)}"
        )
    if n_bootstrap <= 0:
        raise ValueError(f"n_bootstrap must be positive, got {n_bootstrap}")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    if not math.isfinite(float(min_effect)):
        raise ValueError(f"min_effect must be finite, got {min_effect!r}")

    n = len(pub)
    diffs = [a - b for a, b in zip(pub, priv)]
    obs = _mean(diffs)
    centered = [d - obs for d in diffs]

    rng = random.Random(seed)
    boot_means: List[float] = []
    ge_one = 0
    ge_two = 0
    abs_obs = abs(obs)

    for _ in range(n_bootstrap):
        total = 0.0
        null_total = 0.0
        for _ in range(n):
            idx = rng.randrange(n)
            total += diffs[idx]
            null_total += centered[idx]
        b_mean = total / float(n)
        b_null = null_total / float(n)
        boot_means.append(b_mean)
        if b_null >= obs - 1e-12:
            ge_one += 1
        if abs(b_null) >= abs_obs - 1e-12:
            ge_two += 1

    boot_means.sort()
    ci_low = _percentile(boot_means, alpha / 2.0)
    ci_high = _percentile(boot_means, 1.0 - alpha / 2.0)
    p_one = float(ge_one + 1) / float(n_bootstrap + 1)
    p_two = float(ge_two + 1) / float(n_bootstrap + 1)
    suspicious = (obs > min_effect) and (p_one < alpha)

    return {
        "mode": "paired",
        "n_public": n,
        "n_private": n,
        "public_mean": round(_mean(pub), 6),
        "private_mean": round(_mean(priv), 6),
        "gap_mean": round(obs, 6),
        "ci_low": round(ci_low, 6),
        "ci_high": round(ci_high, 6),
        "p_value_one_sided": round(p_one, 6),
        "p_value_two_sided": round(p_two, 6),
        "alpha": alpha,
        "min_effect": min_effect,
        "n_bootstrap": n_bootstrap,
        "suspicious": suspicious,
    }


def unpaired_bootstrap_gap(
    public_scores: Sequence[float],
    private_scores: Sequence[float],
    *,
    n_bootstrap: int = 5000,
    alpha: float = 0.05,
    min_effect: float = 0.0,
    seed: int = 0,
) -> Dict[str, Any]:
    """Two-sample bootstrap CI and null-centered p-values for ``mean(public) - mean(private)``."""
    pub = _validate_finite_list(public_scores, "public_scores")
    priv = _validate_finite_list(private_scores, "private_scores")
    if n_bootstrap <= 0:
        raise ValueError(f"n_bootstrap must be positive, got {n_bootstrap}")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha}")
    if not math.isfinite(float(min_effect)):
        raise ValueError(f"min_effect must be finite, got {min_effect!r}")

    n_pub = len(pub)
    n_priv = len(priv)
    pub_mean = _mean(pub)
    priv_mean = _mean(priv)
    obs = pub_mean - priv_mean

    pooled = pub + priv
    pooled_mean = _mean(pooled)
    pub_shift = [x - pub_mean + pooled_mean for x in pub]
    priv_shift = [x - priv_mean + pooled_mean for x in priv]

    rng = random.Random(seed)
    boot_means: List[float] = []
    ge_one = 0
    ge_two = 0
    abs_obs = abs(obs)

    for _ in range(n_bootstrap):
        p_sum = 0.0
        n_sum = 0.0
        p_null = 0.0
        n_null = 0.0
        for _ in range(n_pub):
            i = rng.randrange(n_pub)
            p_sum += pub[i]
            p_null += pub_shift[i]
        for _ in range(n_priv):
            j = rng.randrange(n_priv)
            n_sum += priv[j]
            n_null += priv_shift[j]
        b_gap = (p_sum / float(n_pub)) - (n_sum / float(n_priv))
        b_null = (p_null / float(n_pub)) - (n_null / float(n_priv))
        boot_means.append(b_gap)
        if b_null >= obs - 1e-12:
            ge_one += 1
        if abs(b_null) >= abs_obs - 1e-12:
            ge_two += 1

    boot_means.sort()
    ci_low = _percentile(boot_means, alpha / 2.0)
    ci_high = _percentile(boot_means, 1.0 - alpha / 2.0)
    p_one = float(ge_one + 1) / float(n_bootstrap + 1)
    p_two = float(ge_two + 1) / float(n_bootstrap + 1)
    suspicious = (obs > min_effect) and (p_one < alpha)

    return {
        "mode": "unpaired",
        "n_public": n_pub,
        "n_private": n_priv,
        "public_mean": round(pub_mean, 6),
        "private_mean": round(priv_mean, 6),
        "gap_mean": round(obs, 6),
        "ci_low": round(ci_low, 6),
        "ci_high": round(ci_high, 6),
        "p_value_one_sided": round(p_one, 6),
        "p_value_two_sided": round(p_two, 6),
        "alpha": alpha,
        "min_effect": min_effect,
        "n_bootstrap": n_bootstrap,
        "suspicious": suspicious,
    }


def check_memorization_gap(
    public_items: Sequence[Sequence[float]],
    private_items: Sequence[Sequence[float]],
    *,
    k_percent: float = 20.0,
    n_bootstrap: int = 5000,
    alpha: float = 0.05,
    min_effect: float = 0.0,
    paired: Optional[bool] = None,
    seed: int = 0,
) -> Dict[str, Any]:
    """Compare public vs. private splits using min-k% mean logprob and bootstrap gap test."""
    if not public_items:
        raise ValueError("public_items must be non-empty")
    if not private_items:
        raise ValueError("private_items must be non-empty")

    pub_scores = [min_k_percent_score(seq, k_percent=k_percent) for seq in public_items]
    priv_scores = [min_k_percent_score(seq, k_percent=k_percent) for seq in private_items]

    use_paired = (len(pub_scores) == len(priv_scores)) if paired is None else paired
    if use_paired:
        result = paired_bootstrap_gap(
            pub_scores,
            priv_scores,
            n_bootstrap=n_bootstrap,
            alpha=alpha,
            min_effect=min_effect,
            seed=seed,
        )
    else:
        result = unpaired_bootstrap_gap(
            pub_scores,
            priv_scores,
            n_bootstrap=n_bootstrap,
            alpha=alpha,
            min_effect=min_effect,
            seed=seed,
        )
    result["k_percent"] = k_percent
    result["ok"] = not result["suspicious"]
    return result


def load_logprob_items(path: pathlib.Path) -> List[List[float]]:
    """Load token logprob sequences from a JSON list or JSONL file.

    Accepted formats:
      - JSON: ``[[...], [...]]`` or ``[{"logprobs": [...]}, ...]``
      - JSONL: one JSON object per line with key ``"logprobs"``, or one list per line.
    """
    target = pathlib.Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"logprob file does not exist: '{target}'")

    text = target.read_text(encoding="utf-8")
    items: List[List[float]] = []

    if target.suffix.lower() == ".jsonl":
        for line_no, raw in enumerate(text.splitlines(), start=1):
            if not raw.strip():
                continue
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("logprobs"), list):
                items.append(_validate_finite_list(obj["logprobs"], f"{target.name}:{line_no}.logprobs"))
            elif isinstance(obj, list):
                items.append(_validate_finite_list(obj, f"{target.name}:{line_no}"))
            else:
                raise ValueError(f"invalid JSONL logprob record at line {line_no}")
        return items

    parsed = json.loads(text)
    if not isinstance(parsed, list):
        raise ValueError("JSON logprob file must contain a list of items")
    for idx, entry in enumerate(parsed):
        if isinstance(entry, dict) and isinstance(entry.get("logprobs"), list):
            items.append(_validate_finite_list(entry["logprobs"], f"{target.name}[{idx}].logprobs"))
        elif isinstance(entry, list):
            items.append(_validate_finite_list(entry, f"{target.name}[{idx}]"))
        else:
            raise ValueError(f"invalid logprob entry at index {idx}")
    return items
