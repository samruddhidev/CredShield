import csv
import io
import json

from scanner.detector import detect_secrets
from scanner.file_scanner import FileResult
from scanner.reporter import finding_guidance, finding_records, format_report, records_to_csv, records_to_json


def _synthetic_result():
    fake_secret = "synthetic private value"
    findings = detect_secrets(f'client_secret = "{fake_secret}"')
    return FileResult("src/example.py", tuple(findings)), fake_secret


def test_finding_records_include_classification_and_redacted_excerpt():
    result, fake_secret = _synthetic_result()

    records = finding_records([result])

    assert len(records) == 1
    assert records[0]["file_path"] == "src/example.py"
    assert records[0]["severity"] == "High"
    assert records[0]["confidence"] == "Medium"
    assert fake_secret not in str(records[0]["excerpt"])


def test_json_export_does_not_contain_raw_synthetic_secret():
    result, fake_secret = _synthetic_result()

    report = records_to_json(finding_records([result]))
    parsed = json.loads(report)

    assert len(parsed) == 1
    assert fake_secret not in report
    assert "[REDACTED]" in report


def test_csv_export_does_not_contain_raw_synthetic_secret():
    result, fake_secret = _synthetic_result()

    report = records_to_csv(finding_records([result]))
    rows = list(csv.DictReader(io.StringIO(report)))

    assert len(rows) == 1
    assert fake_secret not in report
    assert rows[0]["credential_type"] == "credential assignment"


def test_text_report_uses_redacted_excerpt():
    result, fake_secret = _synthetic_result()

    report = format_report([result])

    assert fake_secret not in report
    assert "[REDACTED]" in report


def test_password_finding_has_beginner_friendly_remediation():
    title, explanation, steps = finding_guidance(
        "credential assignment", "db_password = [REDACTED]"
    )

    assert title == "Hardcoded password detected"
    assert "source code" in explanation
    assert any("Change it" in step for step in steps)


def test_high_entropy_guidance_explains_uncertainty():
    title, explanation, steps = finding_guidance("high-entropy string")

    assert title == "Suspicious high-entropy string"
    assert "could be a secret" in explanation
    assert any("harmless" in step for step in steps)
