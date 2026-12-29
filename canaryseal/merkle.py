"""Canonical SHA-256 Merkle holdout anchoring and sealedlog-compatible hash chain.

The public anchor manifest exposes **only**::

    {
      "schema_version": 1,
      "merkle_root": "<64-hex>",
      "file_count": 42,
      "total_bytes": 123456,
      "created_utc": "2026-12-29T16:00:00Z",
      "seal_chain": [
        {"seq": 0, "ts": "...", "prev": "sealedlog:genesis:v1", "seal": "...", "entry": {...}}
      ]
    }

ZERO private filenames, directory paths, individual file hashes, or file
contents are emitted into the public anchor manifest.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import pathlib
import stat
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

__all__ = [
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
]

GENESIS = "sealedlog:genesis:v1"
SCHEMA_VERSION = 1
PUBLIC_MANIFEST_KEYS: Tuple[str, ...] = (
    "schema_version",
    "merkle_root",
    "file_count",
    "total_bytes",
    "created_utc",
    "seal_chain",
)

Key = Union[str, bytes, None]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _key_bytes(key: Key) -> Optional[bytes]:
    if key is None:
        return None
    return key.encode("utf-8") if isinstance(key, str) else key


def canonical(obj: Any) -> str:
    """Deterministic JSON encoding matching ``sealedlog``."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def seal_record(seq: int, ts: str, prev: str, entry: Any, *, key: Key = None) -> str:
    """Compute a ``sealedlog``-compatible SHA-256 (or HMAC-SHA256) chain seal."""
    preimage = canonical({"seq": seq, "ts": ts, "prev": prev, "entry": entry}).encode("utf-8")
    kb = _key_bytes(key)
    if kb is not None:
        return hmac.new(kb, preimage, hashlib.sha256).hexdigest()
    return hashlib.sha256(preimage).hexdigest()


@dataclass(frozen=True)
class ChainRecord:
    """Single tamper-evident record matching the ``sealedlog`` schema."""

    seq: int
    ts: str
    prev: str
    seal: str
    entry: Any

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "prev": self.prev,
            "seal": self.seal,
            "entry": self.entry,
        }


@dataclass(frozen=True)
class ChainVerification:
    """Result of verifying a ``sealedlog``-compatible hash chain."""

    ok: bool
    count: int
    head: Optional[str]
    broken_seq: Optional[int] = None
    reason: Optional[str] = None

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "count": self.count,
            "head": self.head,
            "broken_seq": self.broken_seq,
            "reason": self.reason,
        }


def _coerce_record(raw: Union[ChainRecord, Dict[str, Any]]) -> ChainRecord:
    if isinstance(raw, ChainRecord):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("chain record must be a mapping")
    for req in ("seq", "ts", "prev", "seal", "entry"):
        if req not in raw:
            raise ValueError(f"chain record missing required field '{req}'")
    if type(raw["seq"]) is not int:
        raise ValueError("chain record 'seq' must be an integer")
    if not isinstance(raw["ts"], str) or not isinstance(raw["prev"], str) or not isinstance(raw["seal"], str):
        raise ValueError("chain record 'ts', 'prev', and 'seal' must be strings")
    return ChainRecord(
        seq=raw["seq"],
        ts=raw["ts"],
        prev=raw["prev"],
        seal=raw["seal"],
        entry=raw["entry"],
    )


def _is_symlink_or_junction(path: Union[pathlib.Path, str]) -> bool:
    """Detect POSIX/Windows symlinks and Windows NTFS junctions."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (file_attrs & reparse_flag))


def verify_chain(
    records: Iterable[Union[ChainRecord, Dict[str, Any]]],
    *,
    genesis: str = GENESIS,
    key: Key = None,
) -> ChainVerification:
    """Verify sequence numbers, links, and seals across a hash chain."""
    prev = genesis
    expected = 0
    count = 0
    head: Optional[str] = None

    for raw in records:
        try:
            r = _coerce_record(raw)
        except ValueError as exc:
            return ChainVerification(False, count, head, expected, f"malformed record ({exc})")
        if r.seq != expected:
            return ChainVerification(
                False, count, head, r.seq, f"out of sequence (expected {expected}, got {r.seq})"
            )
        if r.prev != prev:
            return ChainVerification(
                False, count, head, r.seq, "broken link (prev does not match the previous seal)"
            )
        expected_seal = seal_record(r.seq, r.ts, r.prev, r.entry, key=key)
        if not hmac.compare_digest(expected_seal.encode("utf-8"), r.seal.encode("utf-8")):
            return ChainVerification(
                False, count, head, r.seq, "tampered (seal does not match the record's contents)"
            )
        prev = r.seal
        head = r.seal
        expected += 1
        count += 1

    return ChainVerification(True, count, head)


def append_chain_record(
    chain: Sequence[Union[ChainRecord, Dict[str, Any]]],
    entry: Any,
    *,
    ts: Optional[str] = None,
    genesis: str = GENESIS,
    key: Key = None,
) -> List[Dict[str, Any]]:
    """Verify existing chain and return a new chain list with ``entry`` appended."""
    check = verify_chain(chain, genesis=genesis, key=key)
    if not check.ok:
        raise ValueError(f"cannot append to invalid seal chain at seq={check.broken_seq}: {check.reason}")

    out = [_coerce_record(r).to_dict() for r in chain]
    seq = check.count
    prev = check.head if check.head is not None else genesis
    stamp = ts if ts is not None else _utc_now_iso()
    seal = seal_record(seq, stamp, prev, entry, key=key)
    out.append(ChainRecord(seq=seq, ts=stamp, prev=prev, seal=seal, entry=entry).to_dict())
    return out


def _sha256_file_digest(path: pathlib.Path) -> Tuple[bytes, int]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.digest(), total


def _leaf_hash(rel_posix_path: str, file_digest: bytes) -> bytes:
    """Domain-separated Merkle leaf hash binding relative path and file bytes."""
    return hashlib.sha256(b"\x00" + rel_posix_path.encode("utf-8") + b"\x00" + file_digest).digest()


def _internal_hash(left: bytes, right: bytes) -> bytes:
    """Domain-separated Merkle internal node hash."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _merkle_root_from_leaves(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return hashlib.sha256(b"\x02empty").hexdigest()
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(_internal_hash(level[idx], level[idx + 1]))
        level = next_level
    return level[0].hex()


def compute_directory_merkle(
    holdout_dir: pathlib.Path,
    *,
    ignore_dirs: Sequence[str] = (".git", "__pycache__"),
) -> Tuple[str, int, int]:
    """Compute ``(merkle_root_hex, file_count, total_bytes)`` for ``holdout_dir``.

    Rejects symlinks so holdout contents are strictly self-contained.
    """
    root = pathlib.Path(holdout_dir)
    if _is_symlink_or_junction(root):
        raise ValueError(f"holdout directory must not be a symlink or junction: '{root}'")
    if not root.is_dir():
        raise FileNotFoundError(f"holdout directory does not exist: '{root}'")

    ignore_set = set(ignore_dirs)
    entries: List[Tuple[str, pathlib.Path]] = []
    for cur_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in ignore_set)
        for dname in dirs:
            dpath = pathlib.Path(cur_root) / dname
            if _is_symlink_or_junction(dpath):
                raise ValueError(f"symlinks are forbidden in holdout directory: '{dpath.relative_to(root).as_posix()}'")
        for fname in sorted(files):
            fpath = pathlib.Path(cur_root) / fname
            rel = fpath.relative_to(root).as_posix()
            if _is_symlink_or_junction(fpath):
                raise ValueError(f"symlinks are forbidden in holdout directory: '{rel}'")
            entries.append((rel, fpath))

    entries.sort(key=lambda item: item[0].encode("utf-8"))
    leaves: List[bytes] = []
    total_bytes = 0
    for rel, fpath in entries:
        digest, size = _sha256_file_digest(fpath)
        leaves.append(_leaf_hash(rel, digest))
        total_bytes += size

    return _merkle_root_from_leaves(leaves), len(entries), total_bytes


def seal_holdout(
    holdout_dir: pathlib.Path,
    *,
    previous_manifest: Optional[Dict[str, Any]] = None,
    created_utc: Optional[str] = None,
    genesis: str = GENESIS,
    key: Key = None,
    ignore_dirs: Sequence[str] = (".git", "__pycache__"),
) -> Dict[str, Any]:
    """Create a public Merkle anchor manifest for a private holdout directory.

    The returned dictionary contains strictly the public metadata keys — never
    private filenames, paths, or file contents.
    """
    root_hex, file_count, total_bytes = compute_directory_merkle(holdout_dir, ignore_dirs=ignore_dirs)
    ts = created_utc if created_utc is not None else _utc_now_iso()
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("created_utc must be a non-empty string")

    prior_chain: Sequence[Dict[str, Any]] = ()
    if previous_manifest is not None:
        if not isinstance(previous_manifest, dict):
            raise ValueError("previous_manifest must be a JSON object")
        raw_prior = previous_manifest.get("seal_chain")
        if not isinstance(raw_prior, list):
            raise ValueError("previous_manifest 'seal_chain' must be a list")
        prior_chain = raw_prior

    entry = {
        "event": "holdout_sealed",
        "merkle_root": root_hex,
        "file_count": file_count,
        "total_bytes": total_bytes,
    }
    seal_chain = append_chain_record(prior_chain, entry, ts=ts, genesis=genesis, key=key)

    return {
        "schema_version": SCHEMA_VERSION,
        "merkle_root": root_hex,
        "file_count": file_count,
        "total_bytes": total_bytes,
        "created_utc": ts,
        "seal_chain": seal_chain,
    }


def verify_manifest_chain(
    manifest: Dict[str, Any],
    *,
    genesis: str = GENESIS,
    key: Key = None,
) -> Dict[str, Any]:
    """Verify the schema and ``sealedlog`` hash chain of a public anchor manifest."""
    errors: List[str] = []
    if not isinstance(manifest, dict):
        return {"ok": False, "chain_ok": False, "errors": ["manifest must be a JSON object"]}

    extra_keys = sorted(set(manifest.keys()) - set(PUBLIC_MANIFEST_KEYS))
    if extra_keys:
        errors.append(f"unexpected_public_keys: {extra_keys}")

    for req in PUBLIC_MANIFEST_KEYS:
        if req not in manifest:
            errors.append(f"missing_field: '{req}'")

    if type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unsupported_schema_version: {manifest.get('schema_version')}")

    for count_field in ("file_count", "total_bytes"):
        val = manifest.get(count_field)
        if type(val) is not int or val < 0:
            errors.append(f"invalid_{count_field}: must be a non-negative integer")

    created_val = manifest.get("created_utc")
    if not isinstance(created_val, str) or not created_val.strip():
        errors.append("invalid_created_utc: must be a non-empty string")

    raw_chain = manifest.get("seal_chain")
    if not isinstance(raw_chain, list) or len(raw_chain) == 0:
        errors.append("invalid_seal_chain: must be a non-empty list")
        return {"ok": False, "chain_ok": False, "errors": errors}

    chain_res = verify_chain(raw_chain, genesis=genesis, key=key)
    if not chain_res.ok:
        errors.append(f"seal_chain_invalid[seq={chain_res.broken_seq}]: {chain_res.reason}")
    else:
        latest_entry = raw_chain[-1].get("entry")
        if not isinstance(latest_entry, dict):
            errors.append("latest_chain_entry_invalid: expected mapping")
        else:
            for field in ("merkle_root", "file_count", "total_bytes"):
                if latest_entry.get(field) != manifest.get(field):
                    errors.append(
                        f"chain_manifest_mismatch[{field}]: chain={latest_entry.get(field)} vs manifest={manifest.get(field)}"
                    )

    return {
        "ok": len(errors) == 0,
        "chain_ok": chain_res.ok,
        "chain_count": chain_res.count,
        "chain_head": chain_res.head,
        "errors": errors,
    }


def verify_holdout_seal(
    holdout_dir: pathlib.Path,
    manifest: Dict[str, Any],
    *,
    genesis: str = GENESIS,
    key: Key = None,
    ignore_dirs: Sequence[str] = (".git", "__pycache__"),
) -> Dict[str, Any]:
    """Verify both the manifest hash chain and the live holdout directory Merkle root."""
    chain_check = verify_manifest_chain(manifest, genesis=genesis, key=key)
    errors = list(chain_check["errors"])

    computed_root, computed_files, computed_bytes = compute_directory_merkle(
        holdout_dir, ignore_dirs=ignore_dirs
    )
    expected_root = manifest.get("merkle_root") if isinstance(manifest, dict) else None
    merkle_match = computed_root == expected_root

    if not merkle_match:
        errors.append(f"merkle_root_mismatch: computed={computed_root} vs expected={expected_root}")
    if isinstance(manifest, dict):
        if computed_files != manifest.get("file_count"):
            errors.append(
                f"file_count_mismatch: computed={computed_files} vs expected={manifest.get('file_count')}"
            )
        if computed_bytes != manifest.get("total_bytes"):
            errors.append(
                f"total_bytes_mismatch: computed={computed_bytes} vs expected={manifest.get('total_bytes')}"
            )

    return {
        "ok": len(errors) == 0,
        "merkle_match": merkle_match,
        "chain_ok": chain_check["chain_ok"],
        "computed_root": computed_root,
        "expected_root": expected_root,
        "computed_file_count": computed_files,
        "computed_total_bytes": computed_bytes,
        "chain_head": chain_check.get("chain_head"),
        "errors": errors,
    }
