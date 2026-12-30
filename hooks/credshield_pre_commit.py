"""Scan staged Git blobs with CredShield before a commit."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scanner.file_scanner import MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, scan_bytes  # noqa: E402
from scanner.upload_scanner import is_supported_filename  # noqa: E402


def _run_git(args: list[str], *, cwd: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def _staged_paths_and_blobs(repo_root: Path) -> tuple[list[bytes], dict[bytes, list[tuple[str, str, int]]]]:
    changed_result = _run_git(
        ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], cwd=repo_root
    )
    if changed_result.returncode:
        raise RuntimeError("could not list staged changes")
    changed_paths = [path for path in changed_result.stdout.split(b"\0") if path]

    index_result = _run_git(["ls-files", "--stage", "-z"], cwd=repo_root)
    if index_result.returncode:
        raise RuntimeError("could not read the Git index")

    blobs: dict[bytes, list[tuple[str, str, int]]] = {}
    for entry in index_result.stdout.split(b"\0"):
        if not entry:
            continue
        try:
            metadata, path = entry.split(b"\t", 1)
            mode, object_id, stage = metadata.decode("ascii").split()
            blobs.setdefault(path, []).append((mode, object_id, int(stage)))
        except (ValueError, UnicodeDecodeError):
            raise RuntimeError("could not parse a Git index entry") from None
    return changed_paths, blobs


def _display_path(path: bytes) -> str:
    decoded = os.fsdecode(path)
    return decoded.encode("utf-8", "backslashreplace").decode("utf-8")


def _blob_size(repo_root: Path, object_id: str) -> int:
    result = _run_git(["cat-file", "-s", object_id], cwd=repo_root)
    if result.returncode:
        raise RuntimeError("could not inspect a staged Git object")
    try:
        return int(result.stdout.strip())
    except ValueError:
        raise RuntimeError("Git returned an invalid staged object size") from None


def _read_blob(repo_root: Path, object_id: str) -> bytes:
    result = _run_git(["cat-file", "blob", object_id], cwd=repo_root)
    if result.returncode:
        raise RuntimeError("could not read a staged Git object")
    return result.stdout


def run_pre_commit(repo_root: Path) -> int:
    """Return a Git hook exit code after scanning changed stage-zero blobs."""
    try:
        changed_paths, index_blobs = _staged_paths_and_blobs(repo_root)
    except RuntimeError as exc:
        print(f"CredShield: staged scan could not start ({exc}). Commit blocked.", file=sys.stderr)
        return 1

    if not changed_paths:
        print("CredShield: no staged files to scan; commit allowed.")
        return 0

    findings: list[tuple[str, int, str]] = []
    problems: list[tuple[str, str]] = []
    skipped_unsupported = 0
    scanned_files = 0
    total_bytes = 0

    for index, raw_path in enumerate(changed_paths):
        path = _display_path(raw_path)
        if index >= MAX_FILES:
            problems.append((path, f"staged scan exceeds the {MAX_FILES} file limit"))
            continue

        entries = index_blobs.get(raw_path, [])
        stage_zero = [entry for entry in entries if entry[2] == 0]
        if not stage_zero:
            # A removed path has no index blob and is excluded by diff-filter above.
            # Missing or conflicted entries cannot be safely treated as clean.
            if entries:
                problems.append((path, "staged file has unresolved index entries"))
            continue
        if len(stage_zero) != 1:
            problems.append((path, "staged file has ambiguous index entries"))
            continue

        mode, object_id, _ = stage_zero[0]
        if mode in {"120000", "160000"}:
            skipped_unsupported += 1
            continue
        if not is_supported_filename(path):
            skipped_unsupported += 1
            continue

        try:
            size = _blob_size(repo_root, object_id)
            if size > MAX_FILE_BYTES:
                problems.append((path, f"staged file exceeds CredShield's {MAX_FILE_BYTES} byte file limit"))
                continue
            if total_bytes + size > MAX_TOTAL_BYTES:
                problems.append((path, f"staged scan exceeds CredShield's {MAX_TOTAL_BYTES} byte total limit"))
                continue
            data = _read_blob(repo_root, object_id)
        except RuntimeError as exc:
            problems.append((path, str(exc)))
            continue

        total_bytes += len(data)
        result = scan_bytes(data, path, max_bytes=MAX_FILE_BYTES)
        if result.error:
            problems.append((path, result.error))
            continue
        scanned_files += 1
        findings.extend((path, finding.line_number, finding.kind) for finding in result.findings)

    if skipped_unsupported:
        print(f"CredShield: skipped {skipped_unsupported} unsupported or non-file staged item(s).")

    if findings or problems:
        print("CredShield Pre-Commit Security Check", file=sys.stderr)
        print("====================================", file=sys.stderr)
        if findings:
            print("WARNING: Potential exposed credentials detected.", file=sys.stderr)
            print(f"Total findings: {len(findings)}", file=sys.stderr)
            for path, line_number, kind in findings:
                print(f"  - {path} | line {line_number} | {kind}", file=sys.stderr)
            print(
                "Remove or replace each exposed credential, then stage the corrected file(s) again with git add.",
                file=sys.stderr,
            )
        if problems:
            if not findings:
                print("WARNING: Some staged files could not be scanned safely.", file=sys.stderr)
            print(f"Files requiring attention: {len(problems)}", file=sys.stderr)
            for path, reason in problems:
                print(f"  - {path}: unable to scan safely ({reason})", file=sys.stderr)
            print("Resolve the scan issue and stage the corrected file(s) again with git add.", file=sys.stderr)
        return 1

    if scanned_files:
        print(f"CredShield: scanned {scanned_files} staged file(s); no potential exposures found. Commit allowed.")
    else:
        print("CredShield: no supported staged source files needed scanning. Commit allowed.")
    return 0


def main() -> int:
    try:
        root_result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError:
        print("CredShield: Git is unavailable; staged files were not scanned.", file=sys.stderr)
        return 1
    if root_result.returncode:
        print("CredShield: not inside a Git repository; staged files were not scanned.", file=sys.stderr)
        return 1
    return run_pre_commit(Path(os.fsdecode(root_result.stdout.strip())))


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
        sys.stderr.reconfigure(errors="backslashreplace")
    raise SystemExit(main())
