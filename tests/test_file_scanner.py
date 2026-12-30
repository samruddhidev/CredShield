from pathlib import Path

import scanner.file_scanner as file_scanner
from scanner.file_scanner import scan_file, scan_path


def test_scans_file_containing_synthetic_credential(tmp_path):
    source_file = tmp_path / "credential.py"
    source_file.write_text('api_key = "synthetic-fake-key-12345"\n', encoding="utf-8")

    results = scan_path(source_file)

    assert len(results) == 1
    assert results[0].error is None
    assert results[0].findings


def test_scans_safe_file_without_findings(tmp_path):
    source_file = tmp_path / "safe.py"
    source_file.write_text("print('hello')\n", encoding="utf-8")

    results = scan_path(source_file)

    assert len(results) == 1
    assert results[0].error is None
    assert results[0].findings == ()


def test_missing_file_returns_error(tmp_path):
    missing_file = tmp_path / "missing.py"

    results = scan_path(missing_file)

    assert len(results) == 1
    assert results[0].error
    assert results[0].findings == ()


def test_scans_folder_containing_multiple_files(tmp_path):
    (tmp_path / "safe.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "credential.py").write_text(
        'password = "synthetic-demo-password"\n', encoding="utf-8"
    )

    results = scan_path(tmp_path)

    assert {result.path for result in results} == {"safe.py", "credential.py"}
    assert len(results) == 2
    assert not next(result for result in results if result.path == "safe.py").findings
    assert next(result for result in results if result.path == "credential.py").findings


def test_binary_file_is_skipped_without_decode_error(tmp_path):
    binary_file = tmp_path / "opaque.dat"
    binary_file.write_bytes(b"\x00\x01\x02binary-data")

    result = scan_file(binary_file)

    assert result.findings == ()
    assert result.error == "Skipped: binary file"


def test_file_larger_than_limit_is_skipped(tmp_path):
    source_file = tmp_path / "large.txt"
    source_file.write_bytes(b"x" * 12)

    result = scan_file(source_file, max_bytes=8)

    assert result.findings == ()
    assert "byte limit" in result.error


def test_total_file_limit_stops_recursive_scan(tmp_path):
    (tmp_path / "a.py").write_text("print('a')", encoding="utf-8")
    (tmp_path / "b.py").write_text("print('b')", encoding="utf-8")

    results = scan_path(tmp_path, max_files=1)

    assert len(results) == 2
    assert "file limit reached" in results[-1].error


def test_total_byte_limit_stops_recursive_scan(tmp_path):
    (tmp_path / "a.py").write_text("12345678", encoding="utf-8")
    (tmp_path / "b.py").write_text("abcdefgh", encoding="utf-8")

    results = scan_path(tmp_path, max_total_bytes=12)

    assert len(results) == 2
    assert results[0].error is None
    assert "byte total limit reached" in results[1].error


def test_changed_file_is_reported_and_not_scanned(tmp_path, monkeypatch):
    source_file = tmp_path / "changing.py"
    source_file.write_text("print('safe')", encoding="utf-8")
    original_open = Path.open

    class MutatingReader:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def fileno(self):
            return self.stream.fileno()

        def read(self, size=-1):
            data = self.stream.read(size)
            with original_open(source_file, "ab") as changed:
                changed.write(b"\n# changed while scanning")
            return data

    def patched_open(path, *args, **kwargs):
        stream = original_open(path, *args, **kwargs)
        if path == source_file and args and args[0] == "rb":
            return MutatingReader(stream)
        return stream

    monkeypatch.setattr(Path, "open", patched_open)
    result = scan_file(source_file)

    assert result.findings == ()
    assert result.error == "Skipped: file changed during scanning"


def test_recursive_traversal_error_is_returned_as_result(tmp_path, monkeypatch):
    def failing_walk(path, *, topdown, onerror, followlinks):
        onerror(PermissionError("blocked", "permission denied", str(path)))
        yield str(path), [], []

    monkeypatch.setattr(file_scanner.os, "walk", failing_walk)

    results = scan_path(tmp_path)

    assert len(results) == 1
    assert results[0].error.startswith("Directory traversal failed:")
