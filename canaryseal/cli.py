"""Command-line interface for canaryseal."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Optional, Sequence

from . import __version__
from .canary import generate_canary, scan_path, stamp_directory, stamp_file
from .memorization import check_memorization_gap, load_logprob_items
from .merkle import seal_holdout, verify_holdout_seal, verify_manifest_chain


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canaryseal",
        description="Benchmark contamination canary stamper, Merkle holdout anchor, and min-k% memorization-gap tester.",
    )
    parser.add_argument("--version", action="version", version=f"canaryseal {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_stamp = sub.add_parser("stamp", help="Idempotently stamp a deterministic canary into a file or directory.")
    p_stamp.add_argument("target", help="File or directory to stamp.")
    p_stamp.add_argument("--suite", default=None, help="Suite name used to derive deterministic canary GUID.")
    p_stamp.add_argument("--seed", default=None, help="Optional seed string for deterministic canary derivation.")
    p_stamp.add_argument("--index", type=int, default=0, help="Item index for deterministic canary derivation.")
    p_stamp.add_argument("--canary", default=None, help="Explicit canary string (overrides --suite/--seed/--index).")

    p_scan = sub.add_parser("scan", help="Scan a file, repo, or JSONL transcript for leaked canaries.")
    p_scan.add_argument("target", help="File or directory to scan.")
    p_scan.add_argument("--suite", default=None, help="Filter matches to a specific suite name.")
    p_scan.add_argument("--canary", action="append", default=None, help="Specific canary string to check (repeatable).")

    p_seal = sub.add_parser("seal-holdout", help="Compute a public Merkle anchor manifest for a private holdout directory.")
    p_seal.add_argument("holdout_dir", help="Private holdout directory to seal.")
    p_seal.add_argument("--out", default=None, help="Optional output path for the public anchor manifest JSON.")
    p_seal.add_argument("--append-to", default=None, help="Existing manifest JSON whose seal_chain should be extended.")
    p_seal.add_argument("--created-utc", default=None, help="Optional explicit ISO-8601 UTC timestamp.")

    p_verify = sub.add_parser("verify-seal", help="Verify a public Merkle anchor manifest and optional holdout directory.")
    p_verify.add_argument("--manifest", required=True, help="Path to public anchor manifest JSON.")
    p_verify.add_argument("--holdout-dir", default=None, help="Optional private holdout directory to verify against the root.")

    p_gap = sub.add_parser("check-gap", help="Test public vs private min-k% logprob memorization gap via bootstrap.")
    p_gap.add_argument("--public", required=True, help="JSON or JSONL file with public-split token logprobs.")
    p_gap.add_argument("--private", required=True, help="JSON or JSONL file with private-split token logprobs.")
    p_gap.add_argument("--k-percent", type=float, default=20.0, help="Percentage of lowest-probability tokens to average.")
    p_gap.add_argument("--bootstrap", type=int, default=5000, help="Number of bootstrap resamples.")
    p_gap.add_argument("--alpha", type=float, default=0.05, help="Significance threshold.")
    p_gap.add_argument("--min-effect", type=float, default=0.0, help="Minimum positive logprob gap to flag.")
    p_gap.add_argument("--seed", type=int, default=0, help="Deterministic RNG seed.")
    p_gap.add_argument("--unpaired", action="store_true", help="Force unpaired two-sample bootstrap.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "stamp":
            if args.canary:
                canary = args.canary
            elif args.suite:
                canary = generate_canary(args.suite, seed=args.seed, index=args.index)
            else:
                raise ValueError("either --canary or --suite is required")

            target = pathlib.Path(args.target)
            if target.is_file():
                changed = stamp_file(target, canary)
                _emit({"ok": True, "canary": canary, "path": str(target), "changed": changed})
            else:
                res = stamp_directory(target, canary)
                _emit({"ok": True, **res})
            return 0

        if args.command == "scan":
            res = scan_path(
                pathlib.Path(args.target),
                known_canaries=args.canary,
                suite=args.suite,
            )
            _emit(res)
            return 0 if res["ok"] else 1

        if args.command == "seal-holdout":
            prev = None
            if args.append_to:
                prev = json.loads(pathlib.Path(args.append_to).read_text(encoding="utf-8"))
            manifest = seal_holdout(
                pathlib.Path(args.holdout_dir),
                previous_manifest=prev,
                created_utc=args.created_utc,
            )
            if args.out:
                out_path = pathlib.Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _emit(manifest)
            return 0

        if args.command == "verify-seal":
            manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
            if args.holdout_dir:
                res = verify_holdout_seal(pathlib.Path(args.holdout_dir), manifest)
            else:
                res = verify_manifest_chain(manifest)
            _emit(res)
            return 0 if res["ok"] else 1

        if args.command == "check-gap":
            pub_items = load_logprob_items(pathlib.Path(args.public))
            priv_items = load_logprob_items(pathlib.Path(args.private))
            paired = False if args.unpaired else None
            res = check_memorization_gap(
                pub_items,
                priv_items,
                k_percent=args.k_percent,
                n_bootstrap=args.bootstrap,
                alpha=args.alpha,
                min_effect=args.min_effect,
                paired=paired,
                seed=args.seed,
            )
            _emit(res)
            return 0 if res["ok"] else 1

    except (OSError, UnicodeDecodeError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
