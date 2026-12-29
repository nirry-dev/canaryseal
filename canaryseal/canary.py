"""Deterministic benchmark canary GUID generation, idempotent stamping, and leak scanning.

Canary format::

    NIRRY-CANARY-<suite>-<uuid>

All generation uses deterministic RFC 4122 UUIDv5 derived from a fixed namespace,
suite name, optional seed, and item index so stamps are reproducible and idempotent.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import pathlib
import re
import stat
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple, Union
import uuid

__all__ = [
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
]

CANARY_PREFIX = "NIRRY-CANARY"
CANARY_NAMESPACE = uuid.UUID("7f3b9a10-4c5d-4e8a-9b2f-1a2b3c4d5e6f")

_SUITE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CANARY_REGEX = re.compile(
    r"NIRRY-CANARY-([A-Za-z0-9][A-Za-z0-9._-]{0,63})-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
_FULL_CANARY_RE = re.compile(r"^" + CANARY_REGEX.pattern + r"$")

_HASH_COMMENT_SUFFIXES = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".r", ".txt", ".csv", ".tsv"}
)
_SLASH_COMMENT_SUFFIXES = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".swift", ".go", ".rs", ".java", ".c", ".cc", ".cpp", ".h", ".hpp"}
)
_HTML_COMMENT_SUFFIXES = frozenset({".md", ".markdown", ".html", ".htm", ".xml", ".svg"})
_ENCODING_COOKIE_RE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-_.a-zA-Z0-9]+")


@dataclass(frozen=True)
class CanaryMatch:
    """Single detected canary occurrence."""

    path: str
    line: int
    canary: str
    suite: str
    guid: str
    snippet: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def generate_canary(suite: str, seed: Union[str, bytes, None] = None, *, index: int = 0) -> str:
    """Generate a deterministic canary GUID string ``NIRRY-CANARY-<suite>-<uuid>``."""
    clean_suite = (suite or "").strip()
    if not _SUITE_RE.match(clean_suite):
        raise ValueError(
            f"invalid suite name '{suite}': must match {_SUITE_RE.pattern}"
        )
    if index < 0:
        raise ValueError(f"index must be non-negative, got {index}")

    if isinstance(seed, bytes):
        seed_part = seed.hex()
    elif seed is None:
        seed_part = ""
    else:
        seed_part = str(seed)

    material = f"{CANARY_PREFIX}:{clean_suite}:{index}:{seed_part}"
    guid = str(uuid.uuid5(CANARY_NAMESPACE, material))
    return f"{CANARY_PREFIX}-{clean_suite}-{guid}"


def is_valid_canary(value: str) -> bool:
    """Return True if ``value`` is a well-formed ``NIRRY-CANARY-<suite>-<uuid>`` string."""
    if not isinstance(value, str):
        return False
    return bool(_FULL_CANARY_RE.match(value))


def format_stamp_comment(canary: str, suffix: str) -> str:
    """Format a comment line containing ``canary`` appropriate for ``suffix``."""
    if not is_valid_canary(canary):
        raise ValueError(f"invalid canary string: '{canary}'")
    ext = suffix.lower()
    if ext in _SLASH_COMMENT_SUFFIXES:
        return f"// canary: {canary}"
    if ext in _HTML_COMMENT_SUFFIXES:
        return f"<!-- canary: {canary} -->"
    return f"# canary: {canary}"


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


def _split_jsonl_lines(text: str) -> List[str]:
    """Split JSONL text strictly on CRLF/LF (never Unicode U+2028/U+2029)."""
    if not text:
        return []
    parts = re.split(r"\r\n|\n", text)
    if text.endswith(("\r\n", "\n")):
        parts.pop()
    return parts


def stamp_jsonl_text(text: str, canary: str, *, field: str = "_canary") -> Tuple[str, bool]:
    """Idempotently attach ``canary`` to every JSON object line in JSONL text."""
    if not is_valid_canary(canary):
        raise ValueError(f"invalid canary string: '{canary}'")
    lines = _split_jsonl_lines(text)
    out_lines: List[str] = []
    changed = False
    for raw in lines:
        if not raw.strip():
            out_lines.append(raw)
            continue
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("JSONL stamping requires each non-empty line to be a JSON object")
        existing = obj.get(field)
        if existing == canary or canary in raw:
            out_lines.append(raw)
            continue
        updated = dict(obj)
        updated[field] = canary
        out_lines.append(json.dumps(updated, ensure_ascii=False, sort_keys=False))
        changed = True
    if not changed:
        return text, False
    trailing = "\n" if text.endswith(("\r\n", "\n")) or out_lines else ""
    return "\n".join(out_lines) + trailing, True


def stamp_text(text: str, canary: str, *, suffix: str = ".txt", json_field: str = "_canary") -> Tuple[str, bool]:
    """Idempotently stamp ``canary`` into text content.

    Returns ``(new_text, changed)``. If ``canary`` is already present, returns
    ``(text, False)`` without modifying the input.
    """
    if not is_valid_canary(canary):
        raise ValueError(f"invalid canary string: '{canary}'")

    ext = suffix.lower()
    if ext == ".jsonl":
        return stamp_jsonl_text(text, canary, field=json_field)
    if ext == ".json":
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ValueError("JSON stamping requires a top-level JSON object")
        if obj.get(json_field) == canary or canary in text:
            return text, False
        updated = dict(obj)
        updated[json_field] = canary
        trailing = "\n" if text.endswith("\n") or not text else ""
        return json.dumps(updated, indent=2, ensure_ascii=False) + trailing, True

    if canary in text:
        return text, False

    stamp_line = format_stamp_comment(canary, ext)
    newline = "\r\n" if "\r\n" in text else "\n"

    # Preserve Python/shell shebang and encoding cookie at the very top of the file.
    if text:
        raw_lines = text.splitlines(keepends=True)
        insert_at = 0
        if raw_lines and raw_lines[0].startswith("#!"):
            insert_at = 1
        if ext == ".py" and insert_at < len(raw_lines) and _ENCODING_COOKIE_RE.match(raw_lines[insert_at]):
            insert_at += 1
        before = "".join(raw_lines[:insert_at])
        after = "".join(raw_lines[insert_at:])
        return f"{before}{stamp_line}{newline}{after}", True

    return f"{stamp_line}{newline}", True


def stamp_file(path: pathlib.Path, canary: str) -> bool:
    """Idempotently stamp ``canary`` into a UTF-8 file. Returns True if modified."""
    target = pathlib.Path(path)
    if _is_symlink_or_junction(target):
        raise ValueError(f"refusing to stamp symlink or junction: '{target}'")
    if not target.is_file():
        raise FileNotFoundError(f"file does not exist: '{target}'")
    with target.open("r", encoding="utf-8", newline="") as fh:
        original = fh.read()
    updated, changed = stamp_text(original, canary, suffix=target.suffix)
    if changed:
        with target.open("w", encoding="utf-8", newline="") as fh:
            fh.write(updated)
    return changed


def stamp_directory(
    root: pathlib.Path,
    canary: str,
    *,
    extensions: Optional[Sequence[str]] = None,
    ignore_dirs: Sequence[str] = (".git", "__pycache__", "node_modules"),
) -> Dict[str, Any]:
    """Idempotently stamp ``canary`` across matching text files in ``root``."""
    root = pathlib.Path(root)
    if _is_symlink_or_junction(root):
        raise ValueError(f"refusing to stamp symlink or junction directory: '{root}'")
    if not root.is_dir():
        raise FileNotFoundError(f"directory does not exist: '{root}'")
    if not is_valid_canary(canary):
        raise ValueError(f"invalid canary string: '{canary}'")

    allowed = (
        frozenset(e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions)
        if extensions is not None
        else (_HASH_COMMENT_SUFFIXES | _SLASH_COMMENT_SUFFIXES | _HTML_COMMENT_SUFFIXES | {".json", ".jsonl"})
    )
    ignore_set = set(ignore_dirs)
    stamped: List[str] = []
    already_stamped: List[str] = []
    skipped: List[str] = []

    for cur_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in ignore_set and not _is_symlink_or_junction(pathlib.Path(cur_root) / d)
        )
        for fname in sorted(files):
            fpath = pathlib.Path(cur_root) / fname
            if _is_symlink_or_junction(fpath):
                continue
            rel = fpath.relative_to(root).as_posix()
            if fpath.suffix.lower() not in allowed:
                skipped.append(rel)
                continue
            try:
                changed = stamp_file(fpath, canary)
            except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
                skipped.append(rel)
                continue
            if changed:
                stamped.append(rel)
            else:
                already_stamped.append(rel)

    return {
        "canary": canary,
        "stamped_count": len(stamped),
        "already_stamped_count": len(already_stamped),
        "skipped_count": len(skipped),
        "stamped_files": stamped,
        "already_stamped_files": already_stamped,
        "skipped_files": skipped,
    }


def _collect_strings(obj: Any) -> List[str]:
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_collect_strings(k))
            out.extend(_collect_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_strings(item))
    return out


def _matches_in_string(
    text: str,
    *,
    source: str,
    line_no: int,
    known_set: Optional[frozenset[str]],
    suite_filter: Optional[str],
    seen: set[Tuple[int, str]],
) -> List[CanaryMatch]:
    found: List[CanaryMatch] = []
    for m in CANARY_REGEX.finditer(text):
        full = m.group(0)
        suite = m.group(1)
        guid = m.group(2)
        if known_set is not None and full not in known_set:
            continue
        if suite_filter is not None and suite != suite_filter:
            continue
        key = (line_no, full)
        if key in seen:
            continue
        seen.add(key)
        start = max(0, m.start() - 20)
        end = min(len(text), m.end() + 20)
        found.append(
            CanaryMatch(
                path=source,
                line=line_no,
                canary=full,
                suite=suite,
                guid=guid,
                snippet=text[start:end].replace("\n", " "),
            )
        )
    return found


def scan_text(
    text: str,
    *,
    source: str = "<string>",
    known_canaries: Optional[Collection[str]] = None,
    suite: Optional[str] = None,
) -> List[CanaryMatch]:
    """Scan text line-by-line for leaked canary strings."""
    known_set = frozenset(known_canaries) if known_canaries is not None else None
    matches: List[CanaryMatch] = []
    seen: set[Tuple[int, str]] = set()
    for idx, line in enumerate(text.splitlines(), start=1):
        matches.extend(
            _matches_in_string(
                line,
                source=source,
                line_no=idx,
                known_set=known_set,
                suite_filter=suite,
                seen=seen,
            )
        )
    return matches


def scan_jsonl(
    path: pathlib.Path,
    *,
    known_canaries: Optional[Collection[str]] = None,
    suite: Optional[str] = None,
) -> List[CanaryMatch]:
    """Scan a JSONL transcript for leaked canaries (raw text and decoded JSON values)."""
    target = pathlib.Path(path)
    known_set = frozenset(known_canaries) if known_canaries is not None else None
    matches: List[CanaryMatch] = []
    seen: set[Tuple[int, str]] = set()
    with target.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh, start=1):
            stripped = line.rstrip("\r\n")
            matches.extend(
                _matches_in_string(
                    stripped,
                    source=str(target),
                    line_no=idx,
                    known_set=known_set,
                    suite_filter=suite,
                    seen=seen,
                )
            )
            if stripped.strip():
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                for val in _collect_strings(parsed):
                    matches.extend(
                        _matches_in_string(
                            val,
                            source=str(target),
                            line_no=idx,
                            known_set=known_set,
                            suite_filter=suite,
                            seen=seen,
                        )
                    )
    return matches


def scan_path(
    target: pathlib.Path,
    *,
    known_canaries: Optional[Collection[str]] = None,
    suite: Optional[str] = None,
    ignore_dirs: Sequence[str] = (".git", "__pycache__", "node_modules"),
) -> Dict[str, Any]:
    """Scan a file or directory tree for leaked benchmark canaries."""
    path = pathlib.Path(target)
    if _is_symlink_or_junction(path):
        raise ValueError(f"refusing to scan symlink or junction: '{path}'")
    if not path.exists():
        raise FileNotFoundError(f"scan target does not exist: '{path}'")

    matches: List[CanaryMatch] = []
    scanned_files = 0

    def _scan_one(fpath: pathlib.Path, display: str) -> None:
        nonlocal scanned_files
        scanned_files += 1
        if fpath.suffix.lower() == ".jsonl":
            found = scan_jsonl(fpath, known_canaries=known_canaries, suite=suite)
            for m in found:
                matches.append(
                    CanaryMatch(
                        path=display,
                        line=m.line,
                        canary=m.canary,
                        suite=m.suite,
                        guid=m.guid,
                        snippet=m.snippet,
                    )
                )
            return
        try:
            raw = fpath.read_bytes()
        except OSError:
            return
        if b"\x00" in raw[:4096]:
            # Likely binary file.
            return
        text = raw.decode("utf-8", errors="replace")
        matches.extend(scan_text(text, source=display, known_canaries=known_canaries, suite=suite))

    if path.is_file():
        _scan_one(path, path.name)
    else:
        ignore_set = set(ignore_dirs)
        for cur_root, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = sorted(
                d for d in dirs
                if d not in ignore_set and not _is_symlink_or_junction(pathlib.Path(cur_root) / d)
            )
            for fname in sorted(files):
                fpath = pathlib.Path(cur_root) / fname
                if _is_symlink_or_junction(fpath):
                    continue
                rel = fpath.relative_to(path).as_posix()
                _scan_one(fpath, rel)

    return {
        "ok": len(matches) == 0,
        "leaked": len(matches) > 0,
        "scanned_files": scanned_files,
        "match_count": len(matches),
        "matches": [m.to_dict() for m in matches],
    }
