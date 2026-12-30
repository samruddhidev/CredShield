"""Redacted human-readable and machine-readable scan reports."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping

from .file_scanner import FileResult


_HIGH_CONFIDENCE_TYPES = {"AWS access key", "GitHub token", "private key"}
_NAMED_CREDENTIAL_TYPES = {"API key", "secret key", "access token", "password", "credential"}
_REPORT_FIELDS = ("file_path", "line_number", "credential_type", "severity", "confidence", "excerpt")


def format_report(results: list[FileResult]) -> str:
    findings = [(result, finding) for result in results for finding in result.findings]
    lines = [f"CredShield scan complete: {len(findings)} finding(s) in {len(results)} file(s)."]
    if not findings:
        lines.append("No credential patterns were detected.")
    for result, finding in findings:
        lines.append(f"{result.path}:{finding.line_number}: {finding.kind} - {finding.excerpt}")
    errors = [(result.path, result.error) for result in results if result.error]
    for path, error in errors:
        lines.append(f"{path}: {error}")
    return "\n".join(lines)


def finding_records(results: Iterable[FileResult]) -> list[dict[str, object]]:
    """Return dashboard/export rows containing only scanner-redacted excerpts."""
    records: list[dict[str, object]] = []
    for result in results:
        for finding in result.findings:
            severity, confidence = _classification(finding.kind)
            records.append(
                {
                    "file_path": result.path,
                    "line_number": finding.line_number,
                    "credential_type": finding.kind,
                    "severity": severity,
                    "confidence": confidence,
                    "excerpt": finding.excerpt,
                }
            )
    return records


def file_summary_records(results: Iterable[FileResult]) -> list[dict[str, object]]:
    """Summarize each submitted file as findings, clean, or skipped/failed."""
    summaries: list[dict[str, object]] = []
    severity_rank = {"High": 3, "Medium": 2, "Low": 1}
    for result in results:
        if result.error:
            summaries.append(
                {
                    "file_path": result.path,
                    "status": "skipped",
                    "finding_count": 0,
                    "severity": None,
                    "message": result.error,
                }
            )
            continue

        if not result.findings:
            summaries.append(
                {
                    "file_path": result.path,
                    "status": "clean",
                    "finding_count": 0,
                    "severity": None,
                    "message": None,
                }
            )
            continue

        severity = max(
            (_classification(finding.kind)[0] for finding in result.findings),
            key=severity_rank.__getitem__,
        )
        summaries.append(
            {
                "file_path": result.path,
                "status": "findings",
                "finding_count": len(result.findings),
                "severity": severity,
                "message": None,
            }
        )
    return summaries


def records_to_json(records: Iterable[Mapping[str, object]]) -> str:
    """Serialize redacted finding rows to JSON."""
    return json.dumps(list(records), indent=2, ensure_ascii=False)


def records_to_csv(records: Iterable[Mapping[str, object]]) -> str:
    """Serialize redacted finding rows to CSV with a stable column order."""
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=_REPORT_FIELDS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(records)
    return output.getvalue()


def _classification(kind: str) -> tuple[str, str]:
    if kind in _HIGH_CONFIDENCE_TYPES:
        return "High", "High"
    if kind in _NAMED_CREDENTIAL_TYPES:
        return "High", "Medium"
    if kind == "credential assignment":
        return "High", "Medium"
    if kind == "high-entropy string":
        return "Medium", "Low"
    return "Medium", "Low"


def finding_guidance(kind: str, excerpt: str = "") -> tuple[str, str, tuple[str, ...]]:
    """Return beginner-friendly warning text and concise remediation steps."""
    if kind in {"private key", "secret key"}:
        return (
            "Potential private key detected",
            "A private key can grant access to systems or data. This pattern does not verify whether the key is valid.",
            (
                "Confirm whether the key is real and still in use.",
                "Revoke or replace it if it may have been exposed.",
                "Remove it from the source and use secure credential storage.",
            ),
        )
    if kind in {"AWS access key", "API key"}:
        return (
            "Possible API key exposure",
            "A value matching a cloud access key pattern was found. CredShield cannot confirm whether it is active.",
            (
                "Check whether this is a real access key.",
                "Revoke or rotate it if it is real or was committed.",
                "Remove it from the source and load its replacement securely.",
            ),
        )
    if kind in {"GitHub token", "access token"}:
        return (
            "Possible access token exposure",
            "A value matching a source-control token pattern was found. The match does not prove that it is valid.",
            (
                "Verify whether the value is an actual token.",
                "Revoke or rotate it if it may have been exposed.",
                "Keep replacement tokens out of source files.",
            ),
        )
    if kind == "high-entropy string":
        return (
            "Suspicious high-entropy string",
            "This value looks unusually random. It could be a secret, or it could be a harmless identifier or encoded value.",
            (
                "Review the value and the code around it.",
                "Check whether it is a genuine credential or harmless data.",
                "If it is a real secret, revoke or rotate it and remove it from source.",
            ),
        )

    if kind == "password":
        return (
            "Hardcoded password detected",
            "A password-like value appears to be assigned directly in source code.",
            (
                "Remove the password from the source code.",
                "Change it if it has been exposed or committed.",
                "Use secure credential storage instead.",
            ),
        )

    label = excerpt.partition("=")[0].partition(":")[0].casefold()
    if "password" in label or "passwd" in label:
        return (
            "Hardcoded password detected",
            "A password-like value appears to be assigned directly in source code.",
            (
                "Remove the password from the source code.",
                "Change it if it has been exposed or committed.",
                "Use secure credential storage instead.",
            ),
        )
    if "token" in label or "authorization" in label:
        return (
            "Possible access token exposure",
            "A token-like value appears to be stored in source code. CredShield cannot confirm whether it is active.",
            (
                "Verify whether the value is an actual token.",
                "Revoke or rotate it if it may have been exposed.",
                "Avoid storing tokens directly in source files.",
            ),
        )
    if "db_" in label or "database" in label:
        return (
            "Possible database credential exposure",
            "A database-related credential appears to be assigned in source code.",
            (
                "Confirm whether the value is used to access a database.",
                "Change it if it has been exposed or committed.",
                "Store replacement credentials outside source files.",
            ),
        )
    if "api" in label or "secret" in label or "credential" in label:
        return (
            "Possible API key exposure",
            "A credential-like value appears to be assigned in source code. The match is not proof that it is valid.",
            (
                "Check whether the value is a real credential.",
                "Revoke or rotate it if it may have been exposed.",
                "Remove it from source and store its replacement securely.",
            ),
        )
    return (
        "Hardcoded credential detected",
        "A credential-like value appears to be assigned directly in source code.",
        (
            "Check whether the value is a real credential.",
            "Revoke or rotate it if it has been exposed.",
            "Move replacement credentials to secure storage.",
        ),
    )
