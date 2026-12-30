import csv
import io
import json

from scanner.reporter import finding_records, records_to_csv, records_to_json
from scanner.upload_scanner import scan_pasted_code


def test_pasted_code_detects_synthetic_password_and_redacts_it():
    fake_password = "synthetic pasted password value"
    code = f"print('starting')\npassword = '{fake_password}'\nprint('done')\n"

    result = scan_pasted_code(code)

    assert result.path == "Pasted code"
    assert result.findings
    assert result.findings[0].line_number == 2
    assert all(fake_password not in finding.excerpt for finding in result.findings)
    assert all("[REDACTED]" in finding.excerpt for finding in result.findings)


def test_pasted_code_detects_synthetic_api_key():
    fake_key = "AKIA1234567890ABCDEF"
    result = scan_pasted_code(f"# config\napi_key = '{fake_key}'\n")

    assert any(finding.kind == "AWS access key" for finding in result.findings)
    assert all(fake_key not in finding.excerpt for finding in result.findings)


def test_safe_pasted_code_has_no_findings():
    result = scan_pasted_code("def greet(name):\n    return f'Hello, {name}!'\n")

    assert result.findings == ()
    assert result.error is None


def test_pasted_code_preserves_line_numbers_for_multiple_findings():
    code = "first = 1\npassword = 'synthetic pass phrase'\nsecond = 2\ntoken = 'synthetic-token-value'\n"

    result = scan_pasted_code(code)

    assert {finding.line_number for finding in result.findings} == {2, 4}


def test_pasted_findings_export_only_redacted_excerpts():
    fake_password = "synthetic export password"
    result = scan_pasted_code(f"password = '{fake_password}'\n")
    records = finding_records([result])
    json_report = records_to_json(records)
    csv_report = records_to_csv(records)
    csv_rows = list(csv.DictReader(io.StringIO(csv_report)))

    assert fake_password not in json_report
    assert fake_password not in csv_report
    assert "[REDACTED]" in json_report
    assert "[REDACTED]" in csv_report
    assert json.loads(json_report)[0]["file_path"] == "Pasted code"
    assert csv_rows[0]["file_path"] == "Pasted code"
