"""Safe in-memory scanning for files uploaded to the local dashboard."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from .file_scanner import MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, FileResult, scan_bytes, scan_text


SUPPORTED_EXTENSIONS = {
    ".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt",
    ".html", ".htm", ".css", ".scss", ".json", ".jsonc", ".yaml", ".yml", ".toml",
    ".txt", ".env", ".ini", ".cfg", ".conf", ".properties", ".sh", ".bash", ".go",
    ".rb", ".php", ".sql", ".xml", ".c", ".h", ".cpp", ".hpp", ".rs", ".swift",
}


class UploadLike(Protocol):
    """Minimal interface implemented by Streamlit's UploadedFile."""

    name: str
    size: int

    def getvalue(self) -> bytes: ...


def scan_uploaded_files(files: Iterable[UploadLike]) -> list[FileResult]:
    """Scan uploaded files in memory without persisting their contents to disk."""
    results: list[FileResult] = []
    total_bytes = 0

    for index, uploaded in enumerate(files):
        name = _safe_filename(uploaded.name)
        if index >= MAX_FILES:
            results.append(
                FileResult(name, (), f"Skipped: upload exceeds the {MAX_FILES} file limit")
            )
            continue

        if not _is_supported(name):
            results.append(FileResult(name, (), "Skipped: unsupported file type"))
            continue

        declared_size = uploaded.size
        if declared_size == 0:
            results.append(FileResult(name, (), "Skipped: uploaded file is empty; no code was scanned"))
            continue
        if declared_size > MAX_FILE_BYTES:
            results.append(FileResult(name, (), f"Skipped: file exceeds {MAX_FILE_BYTES} byte limit"))
            continue
        if total_bytes + declared_size > MAX_TOTAL_BYTES:
            results.append(FileResult(name, (), f"Skipped: combined uploads exceed {MAX_TOTAL_BYTES} byte limit"))
            continue

        try:
            data = uploaded.getvalue()
        except (OSError, ValueError):
            results.append(FileResult(name, (), "Could not read uploaded file"))
            continue

        if len(data) > MAX_FILE_BYTES:
            results.append(FileResult(name, (), f"Skipped: file exceeds {MAX_FILE_BYTES} byte limit"))
            continue
        if not data:
            results.append(FileResult(name, (), "Skipped: uploaded file is empty; no code was scanned"))
            continue
        if total_bytes + len(data) > MAX_TOTAL_BYTES:
            results.append(FileResult(name, (), f"Skipped: combined uploads exceed {MAX_TOTAL_BYTES} byte limit"))
            continue

        total_bytes += len(data)
        results.append(scan_bytes(data, name, max_bytes=MAX_FILE_BYTES))

    return results


def scan_pasted_code(code: str, *, max_bytes: int = MAX_FILE_BYTES) -> FileResult:
    """Scan a pasted snippet directly in memory under the normal file-size limit."""
    return scan_text(code, "Pasted code", max_bytes=max_bytes)


def _safe_filename(filename: str) -> str:
    """Strip path components supplied as upload names before displaying a name."""
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return name or "uploaded-file"


def _is_supported(filename: str) -> bool:
    return is_supported_filename(filename)


def is_supported_filename(filename: str) -> bool:
    """Return whether a filename uses one of CredShield's supported text extensions."""
    lowered = _safe_filename(filename).lower()
    return lowered == ".env" or lowered.startswith(".env.") or any(
        lowered.endswith(extension) for extension in SUPPORTED_EXTENSIONS
    )
