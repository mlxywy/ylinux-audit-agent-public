"""Safe repository workspace with path jail, multi-encoding decode, and read provenance."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp",
    ".swf", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".zip", ".tar", ".gz",
}

DEFAULT_EXCLUDED_PREFIXES = (
    ".git/",
    "ymedia/js/syntaxhighlighter/",
    "ymedia/js/jquery-ui/",
    "ymedia/1g1gasset/",
    "ymedia/images/",
)

DEFAULT_EXCLUDED_GLOBS = (
    "ymedia/js/jquery*.js",
)


def is_vendor_or_binary(rel_posix: str) -> bool:
    """Return True if path belongs to vendored frontend libraries or binary assets."""
    lower = rel_posix.lower()
    if any(lower == p.rstrip("/") or lower.startswith(p) for p in DEFAULT_EXCLUDED_PREFIXES):
        return True
    if any(fnmatch.fnmatch(lower, pat) for pat in DEFAULT_EXCLUDED_GLOBS):
        return True
    ext = Path(lower).suffix
    return ext in BINARY_EXTENSIONS


def decode_text_bytes(raw: bytes) -> tuple[str, str]:
    """Decode legacy Python 2 / Chinese repository bytes safely."""
    for enc in ("utf-8-sig", "gb18030"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace"), "latin-1"


class RepoWorkspace:
    """Sandboxed read-only view over the target repository."""

    MAX_READ_LINES = 250

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        if not self.root.exists() or not self.root.is_dir():
            raise FileNotFoundError(f"Target repository path does not exist: {self.root}")
        self._read_intervals: dict[str, list[tuple[int, int]]] = {}

    def resolve_safe_path(self, rel_path: str) -> Path:
        """Resolve a relative path inside `self.root`, rejecting traversal and symlink escapes."""
        if not rel_path or not isinstance(rel_path, str):
            raise ValueError("Path must be a non-empty string.")
        cleaned = rel_path.strip().replace("\\", "/")
        candidate_raw = Path(cleaned)
        if candidate_raw.is_absolute() or re.match(r"^[a-zA-Z]:", cleaned):
            raise ValueError(f"Absolute paths are not allowed: {rel_path}")
        resolved = (self.root / cleaned).resolve()
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise ValueError(f"Path escapes repository root: {rel_path}") from exc
        return resolved

    def to_rel_posix(self, path: Path) -> str:
        """Convert an inside-root Path to normalized POSIX relative string."""
        rel = path.resolve().relative_to(self.root).as_posix()
        return "." if rel == "" else rel

    def record_read(self, rel_path: str, start_line: int, end_line: int) -> None:
        norm = self.to_rel_posix(self.resolve_safe_path(rel_path))
        intervals = self._read_intervals.setdefault(norm, [])
        intervals.append((start_line, end_line))
        # Merge overlapping or adjacent intervals so multi-chunk reads verify cleanly.
        intervals.sort()
        merged: list[tuple[int, int]] = []
        for s, e in intervals:
            if not merged or s > merged[-1][1] + 1:
                merged.append((s, e))
            else:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        self._read_intervals[norm] = merged

    def was_range_read(self, rel_path: str, start_line: int, end_line: int) -> bool:
        try:
            norm = self.to_rel_posix(self.resolve_safe_path(rel_path))
        except ValueError:
            return False
        for s, e in self._read_intervals.get(norm, []):
            if s <= start_line and e >= end_line:
                return True
        return False

    def get_files_read(self) -> list[str]:
        return sorted(self._read_intervals.keys())

    def read_lines(self, rel_path: str) -> tuple[list[str], str, str]:
        """Read all lines of a file inside the repo, returning (lines, encoding, norm_rel_path)."""
        target = self.resolve_safe_path(rel_path)
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"File not found in repository: {rel_path}")
        raw = target.read_bytes()
        if b"\x00" in raw[:4096]:
            raise ValueError(f"Binary file cannot be read as text: {rel_path}")
        text, encoding = decode_text_bytes(raw)
        lines = text.splitlines()
        return lines, encoding, self.to_rel_posix(target)

    def iter_files(
        self,
        subpath: str = ".",
        include_vendor: bool = False,
        extensions: set[str] | None = None,
    ) -> tuple[list[str], int]:
        """Return sorted relative POSIX file paths and count of excluded vendor/binary files."""
        base = self.resolve_safe_path(subpath)
        if not base.exists():
            raise FileNotFoundError(f"Path not found in repository: {subpath}")
        if base.is_file():
            rel = self.to_rel_posix(base)
            return [rel], 0

        results: list[str] = []
        excluded = 0
        for item in sorted(base.rglob("*")):
            if not item.is_file():
                continue
            try:
                rel = self.to_rel_posix(item)
            except ValueError:
                continue
            if rel.startswith(".git/") or rel == ".git":
                excluded += 1
                continue
            if not include_vendor and is_vendor_or_binary(rel):
                excluded += 1
                continue
            if extensions and item.suffix.lower() not in extensions:
                continue
            results.append(rel)
        return results, excluded

    def list_files(
        self,
        path: str = ".",
        pattern: str | None = None,
        include_vendor: bool = False,
        max_results: int = 200,
    ) -> dict[str, Any]:
        files, excluded = self.iter_files(subpath=path, include_vendor=include_vendor)
        if pattern:
            files = [f for f in files if fnmatch.fnmatch(f, pattern) or fnmatch.fnmatch(Path(f).name, pattern)]
        capped = files[: max(1, min(max_results, 500))]
        return {
            "base_path": path,
            "total_matched": len(files),
            "returned": len(capped),
            "excluded_vendor_or_binary": excluded,
            "truncated": len(files) > len(capped),
            "files": capped,
        }

    def read_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int = 200,
    ) -> dict[str, Any]:
        lines, encoding, norm_rel = self.read_lines(path)
        total = len(lines)
        if total == 0:
            self.record_read(norm_rel, 1, 1)
            return {
                "file_path": norm_rel,
                "encoding": encoding,
                "total_lines": 0,
                "start_line": 1,
                "end_line": 0,
                "truncated": False,
                "content": "",
            }

        s = max(1, int(start_line))
        e = max(s, int(end_line))
        truncated = False
        if e - s + 1 > self.MAX_READ_LINES:
            e = s + self.MAX_READ_LINES - 1
            truncated = True
        if s > total:
            raise ValueError(f"start_line {s} exceeds total_lines {total} in {norm_rel}")
        e = min(e, total)

        self.record_read(norm_rel, s, e)
        numbered = [
            f"L{idx:04d}: {lines[idx - 1]}"
            for idx in range(s, e + 1)
        ]
        return {
            "file_path": norm_rel,
            "encoding": encoding,
            "total_lines": total,
            "start_line": s,
            "end_line": e,
            "truncated": truncated or e < total,
            "content": "\n".join(numbered),
        }

    def search_code(
        self,
        query: str,
        path: str = ".",
        is_regex: bool = False,
        case_sensitive: bool = False,
        include_vendor: bool = False,
        max_results: int = 40,
    ) -> dict[str, Any]:
        if not query:
            raise ValueError("query must be non-empty.")
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(query if is_regex else re.escape(query), flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex query: {exc}") from exc

        files, _ = self.iter_files(subpath=path, include_vendor=include_vendor)
        limit = max(1, min(int(max_results), 100))
        matches: list[dict[str, Any]] = []
        total_hits = 0

        for rel in files:
            try:
                lines, _, _ = self.read_lines(rel)
            except (ValueError, OSError):
                continue
            for idx, line in enumerate(lines, start=1):
                if pattern.search(line):
                    total_hits += 1
                    if len(matches) < limit:
                        matches.append(
                            {
                                "file_path": rel,
                                "line": idx,
                                "snippet": line.strip()[:240],
                            }
                        )

        return {
            "query": query,
            "is_regex": is_regex,
            "total_hits": total_hits,
            "returned": len(matches),
            "truncated": total_hits > len(matches),
            "matches": matches,
        }
