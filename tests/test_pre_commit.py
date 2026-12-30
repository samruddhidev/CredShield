from __future__ import annotations

import subprocess
import sys
import os
from pathlib import Path
import shutil


PROJECT_ROOT = Path(__file__).resolve().parents[1]
HOOK_CHECKER = PROJECT_ROOT / "hooks" / "credshield_pre_commit.py"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )


def _new_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    _git(repo, "config", "user.name", "CredShield Test")
    _git(repo, "config", "user.email", "credshield-test@example.invalid")
    return repo


def _run_checker(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HOOK_CHECKER)],
        cwd=repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def test_staged_synthetic_api_key_blocks_commit_without_printing_value(tmp_path):
    repo = _new_repo(tmp_path)
    fake_key = "AKIA1234567890ABCDEF"
    (repo / "credentials.py").write_text(f'api_key = "{fake_key}"\n', encoding="utf-8")
    _git(repo, "add", "--", "credentials.py")

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "CredShield Pre-Commit Security Check" in result.stderr
    assert "WARNING: Potential exposed credentials detected." in result.stderr
    assert "Total findings: 1" in result.stderr
    assert "credentials.py | line 1 | AWS access key" in result.stderr
    assert "Remove or replace each exposed credential" in result.stderr
    assert "AWS access key" in result.stderr
    assert fake_key not in result.stdout + result.stderr


def test_staged_synthetic_password_blocks_commit(tmp_path):
    repo = _new_repo(tmp_path)
    fake_password = "synthetic hook password value"
    (repo / "config.py").write_text(f'db_password = "{fake_password}"\n', encoding="utf-8")
    _git(repo, "add", "--", "config.py")

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "config.py | line 1 | credential assignment" in result.stderr
    assert "credential assignment" in result.stderr
    assert "stage the corrected file(s) again" in result.stderr
    assert fake_password not in result.stdout + result.stderr


def test_clean_staged_file_allows_commit(tmp_path):
    repo = _new_repo(tmp_path)
    (repo / "safe.py").write_text("print('hello')\n", encoding="utf-8")
    _git(repo, "add", "--", "safe.py")

    result = _run_checker(repo)

    assert result.returncode == 0
    assert "no potential exposures found" in result.stdout


def test_deleted_file_is_ignored(tmp_path):
    repo = _new_repo(tmp_path)
    deleted_file = repo / "old.py"
    deleted_file.write_text("print('safe')\n", encoding="utf-8")
    _git(repo, "add", "--", "old.py")
    _git(repo, "commit", "--quiet", "-m", "initial")
    deleted_file.unlink()
    _git(repo, "add", "-u", "--", "old.py")

    result = _run_checker(repo)

    assert result.returncode == 0
    assert "no staged files to scan" in result.stdout


def test_renamed_staged_file_is_scanned_at_new_path(tmp_path):
    repo = _new_repo(tmp_path)
    old_file = repo / "old.py"
    old_file.write_text("print('safe')\n", encoding="utf-8")
    _git(repo, "add", "--", "old.py")
    _git(repo, "commit", "--quiet", "-m", "initial")
    new_file = repo / "renamed config.py"
    _git(repo, "mv", "old.py", "renamed config.py")
    fake_password = "synthetic renamed-file password"
    new_file.write_text(f'password = "{fake_password}"\n', encoding="utf-8")
    _git(repo, "add", "--", "renamed config.py")

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "renamed config.py | line 1 | credential assignment" in result.stderr
    assert fake_password not in result.stdout + result.stderr


def test_filename_with_spaces_is_scanned(tmp_path):
    repo = _new_repo(tmp_path)
    relative_path = Path("source folder") / "config file.py"
    target = repo / relative_path
    target.parent.mkdir()
    target.write_text("password = 'synthetic spaced-path password'\n", encoding="utf-8")
    _git(repo, "add", "--", str(relative_path))

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "source folder/config file.py | line 1 | credential assignment" in result.stderr
    assert "synthetic spaced-path password" not in result.stdout + result.stderr


def test_staged_blob_is_scanned_instead_of_unstaged_worktree_version(tmp_path):
    repo = _new_repo(tmp_path)
    fake_key = "AKIA1234567890ABCDEF"
    target = repo / "config.py"
    target.write_text(f'api_key = "{fake_key}"\n', encoding="utf-8")
    _git(repo, "add", "--", "config.py")
    target.write_text("print('working tree is clean')\n", encoding="utf-8")

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "AWS access key" in result.stderr
    assert fake_key not in result.stdout + result.stderr


def test_unsupported_staged_file_is_skipped_safely(tmp_path):
    repo = _new_repo(tmp_path)
    (repo / "notes.md").write_text("API_KEY = 'synthetic-not-scanned'\n", encoding="utf-8")
    _git(repo, "add", "--", "notes.md")

    result = _run_checker(repo)

    assert result.returncode == 0
    assert "skipped 1 unsupported" in result.stdout
    assert "synthetic-not-scanned" not in result.stdout + result.stderr


def test_unreadable_binary_staged_source_blocks_commit_safely(tmp_path):
    repo = _new_repo(tmp_path)
    (repo / "opaque.py").write_bytes(b"\x00not UTF-8 source")
    _git(repo, "add", "--", "opaque.py")

    result = _run_checker(repo)

    assert result.returncode != 0
    assert "opaque.py" in result.stderr
    assert "unable to scan safely" in result.stderr


def test_installed_hook_blocks_commit_through_git(tmp_path):
    repo = _new_repo(tmp_path)
    shutil.copytree(PROJECT_ROOT / "scanner", repo / "scanner")
    hooks_dir = repo / "hooks"
    hooks_dir.mkdir()
    shutil.copy2(PROJECT_ROOT / "hooks" / "pre-commit", hooks_dir / "pre-commit")
    shutil.copy2(HOOK_CHECKER, hooks_dir / "credshield_pre_commit.py")
    os.chmod(hooks_dir / "pre-commit", 0o755)
    _git(repo, "config", "core.hooksPath", "hooks")

    fake_key = "AKIA1234567890ABCDEF"
    (repo / "credentials.py").write_text(f'api_key = "{fake_key}"\n', encoding="utf-8")
    _git(repo, "add", "--", "credentials.py")
    commit = subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "blocked by CredShield"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )

    assert commit.returncode != 0
    assert "CredShield Pre-Commit Security Check" in commit.stderr
    assert "WARNING: Potential exposed credentials detected." in commit.stderr
    assert "Total findings: 1" in commit.stderr
    assert "credentials.py | line 1 | AWS access key" in commit.stderr
    assert fake_key not in commit.stdout + commit.stderr


def test_external_hooks_path_runs_checker_from_launcher_directory(tmp_path):
    repo = _new_repo(tmp_path)
    external_project = tmp_path / "CredShield external hooks"
    external_hooks = external_project / "hooks"
    external_hooks.mkdir(parents=True)
    shutil.copytree(PROJECT_ROOT / "scanner", external_project / "scanner")
    shutil.copy2(PROJECT_ROOT / "hooks" / "pre-commit", external_hooks / "pre-commit")
    shutil.copy2(HOOK_CHECKER, external_hooks / "credshield_pre_commit.py")
    os.chmod(external_hooks / "pre-commit", 0o755)
    _git(repo, "config", "core.hooksPath", str(external_hooks))

    (repo / "safe.py").write_text("print('safe')\n", encoding="utf-8")
    _git(repo, "add", "--", "safe.py")
    commit = subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "external CredShield hook"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )

    assert commit.returncode == 0, commit.stdout + commit.stderr
    assert "CredShield: scanned 1 staged file(s)" in commit.stderr
