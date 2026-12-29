# canaryseal

Benchmark contamination canary stamper, Merkle holdout anchor, and min-k%
memorization-gap tester. Pure Python 3.9+ standard library — zero runtime
dependencies.

## Features

- **Canary GUIDs (`canaryseal.canary`)**: Generates deterministic
  `NIRRY-CANARY-<suite>-<uuid>` strings, stamps source files, Markdown, JSON,
  and JSONL idempotently (preserving shebangs and encoding cookies), and scans
  repositories or JSONL transcripts for leaked canaries.
- **Merkle Holdout Anchor (`canaryseal.merkle`)**: Computes a domain-separated
  canonical SHA-256 Merkle root over a private holdout directory and anchors it
  in a `sealedlog`-compatible `{seq, ts, prev, seal, entry}` hash chain. The
  public anchor manifest exposes only `{schema_version, merkle_root, file_count,
  total_bytes, created_utc, seal_chain}` — zero private filenames or contents.
- **Min-k% Memorization-Gap Tester (`canaryseal.memorization`)**: Scores public
  vs. private token log-probabilities with Min-K% Prob and computes deterministic
  paired (or unpaired) bootstrap confidence intervals and null-centered p-values
  to flag suspicious public-split memorization.

## CLI

```sh
canaryseal stamp ./benchmark --suite suite-a --seed 2026-12-29
canaryseal scan ./transcripts.jsonl --suite suite-a
canaryseal seal-holdout ./private-holdout --out ./public-anchor.json
canaryseal verify-seal --manifest ./public-anchor.json --holdout-dir ./private-holdout
canaryseal check-gap --public ./pub.jsonl --private ./priv.jsonl --k-percent 20
```

## Development

```sh
python -m unittest discover -s tests -v
```

## License

MIT © 2026 Nirry. See [LICENSE](LICENSE).
