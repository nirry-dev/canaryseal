# Changelog

## 0.1.0 — 2026-12-29

- Initial zero-dependency release of `canaryseal`.
- Added `canaryseal.canary` for deterministic `NIRRY-CANARY-<suite>-<uuid>` generation, idempotent stamping (code, Markdown, JSON, JSONL), and repository/transcript leak scanning.
- Added `canaryseal.merkle` for domain-separated SHA-256 Merkle holdout anchoring with zero filename/content leakage and `sealedlog`-compatible hash-chain append & verify.
- Added `canaryseal.memorization` for Min-K% Prob scoring and deterministic paired/unpaired bootstrap memorization-gap testing.
- Added `canaryseal` CLI (`stamp`, `scan`, `seal-holdout`, `verify-seal`, `check-gap`).
