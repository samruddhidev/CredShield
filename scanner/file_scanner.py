"""Filesystem traversal and source-file scanning."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .detector import Finding, detect_secrets


MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 25_000_000
MAX_FILES = 10_000
SKIP_DIRS = {".git", ".hg", ".svn", "venv", ".venv", "node_modules", "__pycache__", ".pytest_cache"}


@dataclass(frozen=True)
class FileResult:
    path: str
    findings: tuple[Finding, ...]
    error: str | None = None


def scan_file(
    path: str | Path,
    *,
    root: str | Path | None = None,
    max_bytes: int = MAX_FILE_BYTES,
) -> FileResult:
    """Scan a single readable text file, reporting paths relative to root."""
    file_path = Path(path)
    display_path = _display_path(file_path, Path(root) if root else file_path.parent)
    try:
        if file_path.is_symlink():
            return FileResult(display_path, (), "Skipped: symbolic links are not scanned")
        with file_path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if before.st_size > max_bytes:
                return FileResult(display_path, (), f"Skipped: file exceeds {max_bytes} byte limit")
            data = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        if len(data) > max_bytes:
            return FileResult(display_path, (), f"Skipped: file exceeds {max_bytes} byte limit")
        if _file_changed(before, after):
            return FileResult(display_path, (), "Skipped: file changed during scanning")
    except OSError as exc:
        return FileResult(display_path, (), f"Could not read file: {exc}")
    return scan_bytes(data, display_path, max_bytes=max_bytes)


def scan_bytes(data: bytes, path: str, *, max_bytes: int = MAX_FILE_BYTES) -> FileResult:
    """Scan in-memory bytes with the same size, binary, decoding, and detection rules."""
    if len(data) > max_bytes:
        return FileResult(path, (), f"Skipped: file exceeds {max_bytes} byte limit")
    if _is_binary(data):
        return FileResult(path, (), "Skipped: binary file")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return FileResult(path, (), "Skipped: file is not valid UTF-8 text")
    return scan_text(text, path, max_bytes=max_bytes)


def scan_text(text: str, path: str, *, max_bytes: int = MAX_FILE_BYTES) -> FileResult:
    """Scan in-memory text with the same byte limit and detector as files."""
    try:
        encoded_size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return FileResult(path, (), "Skipped: text contains invalid Unicode")
    if encoded_size > max_bytes:
        return FileResult(path, (), f"Skipped: file exceeds {max_bytes} byte limit")
    return FileResult(path, tuple(detect_secrets(text)))


def scan_path(
    path: str | Path,
    *,
    max_files: int = MAX_FILES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> list[FileResult]:
    """Scan a file or a bounded recursive set of text files under a directory."""
    target = Path(path)
    if target.is_file():
        return [scan_file(target, root=target.parent)]
    if not target.is_dir():
        return [FileResult(str(target), (), "Path does not exist or is not accessible")]

    results: list[FileResult] = []
    total_bytes = 0
    files_seen = 0

    def record_walk_error(exc: OSError) -> None:
        results.append(FileResult(str(exc.filename or target), (), f"Directory traversal failed: {exc.strerror or exc}"))

    try:
        for current, directories, filenames in os.walk(target, topdown=True, onerror=record_walk_error, followlinks=False):
            directories[:] = sorted(
                directory
                for directory in directories
                if directory not in SKIP_DIRS and not (Path(current) / directory).is_symlink()
            )
            for filename in sorted(filenames):
                candidate = Path(current) / filename
                if candidate.is_symlink():
                    continue
                if candidate.suffix.lower() in {".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".exe", ".dll"}:
                    continue
                if files_seen >= max_files:
                    results.append(FileResult(str(candidate), (), f"Scan stopped: {max_files} file limit reached"))
                    return results
                files_seen += 1
                try:
                    size = candidate.stat().st_size
                except OSError as exc:
                    results.append(FileResult(_display_path(candidate, target), (), f"Could not inspect file: {exc}"))
                    continue
                if total_bytes + size > max_total_bytes:
                    results.append(FileResult(_display_path(candidate, target), (), f"Scan stopped: {max_total_bytes} byte total limit reached"))
                    return results
                remaining_bytes = max_total_bytes - total_bytes
                total_bytes += size
                results.append(
                    scan_file(candidate, root=target, max_bytes=min(MAX_FILE_BYTES, remaining_bytes))
                )
    except OSError as exc:
        record_walk_error(exc)
    return results


def _file_changed(before: os.stat_result, after: os.stat_result) -> bool:
    return before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns


def _is_binary(data: bytes) -> bool:
    if b"\0" in data:
        return True
    if not data:
        return False
    allowed_controls = {8, 9, 10, 12, 13}
    control_bytes = sum(byte < 32 and byte not in allowed_controls or byte == 127 for byte in data)
    return control_bytes / len(data) > 0.05


def _display_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except (OSError, ValueError):
        return path.name
