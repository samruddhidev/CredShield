from dataclasses import dataclass

from scanner.file_scanner import MAX_FILE_BYTES
from scanner.reporter import file_summary_records, finding_records
import scanner.upload_scanner as upload_scanner
from scanner.upload_scanner import scan_uploaded_files


@dataclass
class FakeUpload:
    name: str
    data: bytes

    @property
    def size(self):
        return len(self.data)

    def getvalue(self):
        return self.data


def test_uploading_safe_synthetic_source_has_no_findings():
    uploaded = FakeUpload("safe.py", b"def greet(name):\n    return f'Hello, {name}'\n")

    results = scan_uploaded_files([uploaded])

    assert len(results) == 1
    assert results[0].error is None
    assert results[0].findings == ()


def test_empty_uploaded_file_is_not_reported_as_a_clean_scan():
    uploaded = FakeUpload("test_credentials.py", b"")

    result = scan_uploaded_files([uploaded])[0]

    assert result.findings == ()
    assert result.error == "Skipped: uploaded file is empty; no code was scanned"
    assert not finding_records([result])


def test_uploaded_fake_api_key_is_detected_and_redacted():
    fake_key = "AKIA1234567890ABCDEF"
    uploaded = FakeUpload("settings.py", f'api_key = "{fake_key}"\n'.encode())

    results = scan_uploaded_files([uploaded])

    assert len(results) == 1
    assert results[0].findings
    assert all(fake_key not in finding.excerpt for finding in results[0].findings)


def test_uploaded_synthetic_database_password_is_detected_and_redacted():
    fake_password = "synthetic database password value"
    uploaded = FakeUpload("database_config.py", f'db_password = "{fake_password}"\n'.encode())

    results = scan_uploaded_files([uploaded])

    assert len(results) == 1
    assert results[0].error is None
    assert any(finding.kind == "credential assignment" for finding in results[0].findings)
    assert all(fake_password not in finding.excerpt for finding in results[0].findings)


def test_uploaded_credentials_are_preserved_in_dashboard_records():
    fake_key = "AKIA1234567890ABCDEF"
    fake_password = "synthetic database password value"
    uploads = [
        FakeUpload("api_config.py", f'api_key = "{fake_key}"\n'.encode()),
        FakeUpload("database_config.py", f'db_password = "{fake_password}"\n'.encode()),
    ]

    records = finding_records(scan_uploaded_files(uploads))

    assert {record["file_path"] for record in records} == {"api_config.py", "database_config.py"}
    assert {record["credential_type"] for record in records} >= {"AWS access key", "credential assignment"}
    assert fake_key not in str(records)
    assert fake_password not in str(records)


def test_multi_file_upload_summary_shows_vulnerable_and_clean_files():
    vulnerable = FakeUpload(
        "vulnerable_app.py",
        b'api_key = "synthetic-fake-api-key"\ndb_password = "synthetic database password"\n',
    )
    safe = FakeUpload("safe_app.py", b"def greet(name):\n    return f'Hello, {name}'\n")

    summaries = file_summary_records(scan_uploaded_files([vulnerable, safe]))
    by_name = {summary["file_path"]: summary for summary in summaries}

    assert len(summaries) == 2
    assert by_name["vulnerable_app.py"]["status"] == "findings"
    assert by_name["vulnerable_app.py"]["finding_count"] == 2
    assert by_name["vulnerable_app.py"]["severity"] == "High"
    assert by_name["safe_app.py"]["status"] == "clean"
    assert by_name["safe_app.py"]["finding_count"] == 0


def test_multiple_uploaded_files_are_scanned():
    uploads = [
        FakeUpload("one.py", b"print('one')"),
        FakeUpload("two.json", b'{"status": "ok"}'),
    ]

    results = scan_uploaded_files(uploads)

    assert [result.path for result in results] == ["one.py", "two.json"]
    assert all(result.error is None for result in results)


def test_unsupported_uploaded_file_is_skipped():
    uploaded = FakeUpload("archive.zip", b"not source")

    result = scan_uploaded_files([uploaded])[0]

    assert result.findings == ()
    assert result.error == "Skipped: unsupported file type"


def test_oversized_uploaded_file_is_rejected_before_reading():
    class OversizedUpload:
        name = "large.py"
        size = MAX_FILE_BYTES + 1

        def getvalue(self):
            raise AssertionError("oversized upload should not be read")

    result = scan_uploaded_files([OversizedUpload()])[0]

    assert result.findings == ()
    assert "byte limit" in result.error


def test_combined_upload_size_limit_rejects_later_file(monkeypatch):
    class DeferredUpload:
        name = "second.py"
        size = 4

        def getvalue(self):
            raise AssertionError("file beyond total limit should not be read")

    monkeypatch.setattr(upload_scanner, "MAX_TOTAL_BYTES", 6)
    uploads = [FakeUpload("first.py", b"1234"), DeferredUpload()]

    results = scan_uploaded_files(uploads)

    assert results[0].error is None
    assert results[1].error == "Skipped: combined uploads exceed 6 byte limit"


def test_upload_filename_path_components_are_removed():
    uploaded = FakeUpload("..\\private\\example.py", b"print('safe')")

    result = scan_uploaded_files([uploaded])[0]

    assert result.path == "example.py"
