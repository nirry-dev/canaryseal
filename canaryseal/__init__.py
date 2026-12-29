"""canaryseal — Benchmark contamination canary stamper, Merkle holdout anchor, & min-k% gap tester.

Zero runtime dependencies (Python 3.9+ stdlib only).
"""

from .canary import (
    CANARY_NAMESPACE,
    CANARY_PREFIX,
    CANARY_REGEX,
    CanaryMatch,
    format_stamp_comment,
    generate_canary,
    is_valid_canary,
    scan_jsonl,
    scan_path,
    scan_text,
    stamp_directory,
    stamp_file,
    stamp_jsonl_text,
    stamp_text,
)
from .memorization import (
    check_memorization_gap,
    load_logprob_items,
    min_k_percent_score,
    paired_bootstrap_gap,
    unpaired_bootstrap_gap,
)
from .merkle import (
    GENESIS,
    PUBLIC_MANIFEST_KEYS,
    SCHEMA_VERSION,
    ChainRecord,
    ChainVerification,
    append_chain_record,
    canonical,
    compute_directory_merkle,
    seal_holdout,
    seal_record,
    verify_chain,
    verify_holdout_seal,
    verify_manifest_chain,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    # canary
    "CANARY_PREFIX",
    "CANARY_NAMESPACE",
    "CANARY_REGEX",
    "CanaryMatch",
    "generate_canary",
    "is_valid_canary",
    "format_stamp_comment",
    "stamp_text",
    "stamp_jsonl_text",
    "stamp_file",
    "stamp_directory",
    "scan_text",
    "scan_jsonl",
    "scan_path",
    # merkle
    "GENESIS",
    "SCHEMA_VERSION",
    "PUBLIC_MANIFEST_KEYS",
    "ChainRecord",
    "ChainVerification",
    "canonical",
    "seal_record",
    "append_chain_record",
    "verify_chain",
    "compute_directory_merkle",
    "seal_holdout",
    "verify_manifest_chain",
    "verify_holdout_seal",
    # memorization
    "min_k_percent_score",
    "paired_bootstrap_gap",
    "unpaired_bootstrap_gap",
    "check_memorization_gap",
    "load_logprob_items",
]
