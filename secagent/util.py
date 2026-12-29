"""Small shared helpers (no third-party imports)."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Iterator


SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache"}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def decode_text(data: bytes) -> str:
    """Decode source bytes defensively.

    The target project is old enough that some files are not valid UTF-8 even
    when they claim to be.  We consistently use the same decoder for both tool
    output and evidence validation so line numbers and quotes stay aligned.
    """
    for enc in ("utf-8-sig", "gb18030", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def read_text_file(path: Path) -> str:
    return decode_text(path.read_bytes())


def truncate(text: str, limit: int, marker: str = "\n...[已截断]...") -> str:
    if limit is None or len(text) <= limit:
        return text
    return text[: max(0, limit - len(marker))] + marker


def to_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def relpath(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def iter_repo_files(root: Path, max_bytes: int = 2 * 1024 * 1024) -> Iterator[Path]:
    """Yield regular files under root, skipping VCS/dependency directories."""
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            p = Path(dirpath) / filename
            try:
                if p.is_symlink():
                    continue
                if p.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield p


def git_commit(root: Path) -> str:
    """Best-effort read of .git/HEAD without invoking git."""
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        if head.startswith("ref:"):
            ref = head.split(":", 1)[1].strip()
            ref_path = git / ref
            if ref_path.exists():
                return ref_path.read_text(encoding="utf-8", errors="replace").strip()
            packed = git / "packed-refs"
            if packed.exists():
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.endswith(" " + ref):
                        return line.split()[0]
        return head or "unknown"
    except OSError:
        return "unknown"


def normalize_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def strip_line_numbers(block: str) -> str:
    """Helper for humans/tests: remove the '123| ' prefix used by read_file."""
    out = []
    for line in block.splitlines():
        out.append(re.sub(r"^\s*\d+\|\s?", "", line))
    return "\n".join(out)


def find_line(lines: list[str], needle: str, start: int = 1) -> int:
    """Return 1-based line number of first line containing needle, or 0."""
    for idx in range(max(0, start - 1), len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 0


def estimate_chars(messages: Iterable[dict]) -> int:
    total = 0
    for m in messages:
        total += len(str(m.get("content") or ""))
        for tc in m.get("tool_calls") or []:
            total += len(str(tc.get("function", {}).get("arguments", "")))
    return total
