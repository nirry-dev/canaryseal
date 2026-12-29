# Changelog

## 0.1.1 — 2026-12-29

### Fixed
- `merkle` & `canary`: Add `_is_symlink_or_junction()` checking `os.path.islink` and Windows `FILE_ATTRIBUTE_REPARSE_POINT` in `compute_directory_merkle`, `stamp_directory`, `stamp_file`, and `scan_path` (including top-level checks).
- `merkle`: Validate `type(v) is int and v >= 0` for `file_count` and `total_bytes`, non-empty string `created_utc`, `isinstance(previous_manifest, dict)`, `type(schema_version) is int`, and use `hmac.compare_digest` in `verify_chain`.
- `canary`: Split JSONL strictly on `\r\n|\n` instead of `.splitlines()` so `\u2028`/`\u2029` inside JSON strings are preserved; read/write `stamp_file` with `newline=""` to preserve LF/CRLF.
- `memorization`: Validate `math.isfinite(min_effect)` in `paired_bootstrap_gap`.
- `cli`: Catch `(OSError, UnicodeDecodeError)` returning exit code 2; add `--version`.

## 0.1.0 — 2026-12-29

- Initial zero-dependency release of `canaryseal`.
- Added `canaryseal.canary` for deterministic `NIRRY-CANARY-<suite>-<uuid>` generation, idempotent stamping (code, Markdown, JSON, JSONL), and repository/transcript leak scanning.
- Added `canaryseal.merkle` for domain-separated SHA-256 Merkle holdout anchoring with zero filename/content leakage and `sealedlog`-compatible hash-chain append & verify.
- Added `canaryseal.memorization` for Min-K% Prob scoring and deterministic paired/unpaired bootstrap memorization-gap testing.
- Added `canaryseal` CLI (`stamp`, `scan`, `seal-holdout`, `verify-seal`, `check-gap`).
