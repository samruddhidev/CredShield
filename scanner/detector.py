"""Pattern based detection for common accidentally exposed credentials."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .entropy import looks_like_secret


@dataclass(frozen=True)
class Finding:
    """A redacted detection result for one source line."""

    line_number: int
    kind: str
    excerpt: str
    rule: str


_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)
_ASSIGNMENT = re.compile(
    r"(?i)(?P<name>(?<![A-Za-z0-9])(?:[A-Za-z0-9]+[_-])*"
    r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|"
    r"private[_-]?key|token|credential)(?:[_-][A-Za-z0-9]+)*(?![A-Za-z0-9]))"
    r"(?P<space>\s*)(?P<separator>[:=])(?P<after>\s*)"
    r"(?P<value>'''(?:\\.|(?!''')[^\\])*?'''|\"\"\"(?:\\.|(?!\"\"\")[^\\])*?\"\"\"|"
    r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|[^\s,;#]+)"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:your(?:[_ -].*)?|change(?:[_ -].*)?|example(?:[_ -].*)?|"
    r"<[^>]*>|\*{3,}|none|null|nil|todo|placeholder|changeme)$"
)
_QUOTED_STRING = re.compile(
    r"(?<!['\"])(?P<quote>['\"])(?!['\"])(?P<value>(?:\\.|(?!(?P=quote))[^\\\r\n]){20,}?)(?P=quote)(?!['\"])")
_ENTROPY_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{20,}(?![A-Za-z0-9+/_=-])")
_ENTROPY_CONTEXT = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|"
    r"private[_-]?key|token|credential|authorization|bearer)\b"
)
_SQL_INSERT_STATEMENT = re.compile(r"(?is)\bINSERT\s+INTO\b(?P<body>[^;]*)(?:;|$)")
_SQL_VALUES = re.compile(r"(?i)\bVALUES\b")
_SQL_STRING_PAIR = re.compile(
    r"(?P<name_literal>'(?:''|[^'])*')\s*,\s*(?P<value_literal>'(?:''|[^'])*')"
)
_SQL_CREDENTIAL_NAME = re.compile(
    r"(?i)^(?:[a-z0-9]+[_ -])*(?:api[_ -]?key|secret[_ -]?key|access[_ -]?token|"
    r"auth[_ -]?token|password|passwd|private[_ -]?key|token|credential)(?:[_ -][a-z0-9]+)*$"
)


def detect_secrets(text: str) -> list[Finding]:
    """Find likely credential patterns in text without returning secret values."""
    findings: list[Finding] = []
    sql_findings = _detect_sql_insert_credentials(text)
    for line_number, line in enumerate(text.splitlines(), start=1):
        findings.extend(sql_findings.get(line_number, ()))
        specific_spans: list[tuple[int, int]] = []
        for rule, pattern in _RULES:
            for match in pattern.finditer(line):
                specific_spans.append(match.span())
                findings.append(
                    Finding(
                        line_number=line_number,
                        kind=rule,
                        excerpt=_redact_line(line),
                        rule=rule,
                    )
                )
        for match in _ASSIGNMENT.finditer(line):
            name = match.group("name")
            value = _unquote(match.group("value"))
            if _is_placeholder(name, value):
                continue
            value_start, value_end = match.span("value")
            if any(start < value_end and end > value_start for start, end in specific_spans):
                # Keep the more specific pattern finding for this same value.
                continue
            findings.append(
                Finding(
                    line_number=line_number,
                    kind="credential assignment",
                    excerpt=_redact_line(line),
                    rule="credential assignment",
                )
            )
        if not any(finding.line_number == line_number for finding in findings) and _ENTROPY_CONTEXT.search(line):
            for match in _QUOTED_STRING.finditer(line):
                candidate = match.group(2)
                if looks_like_secret(candidate, context=line):
                    findings.append(
                        Finding(
                            line_number=line_number,
                            kind="high-entropy string",
                            excerpt=_redact_line(line),
                            rule="high-entropy string",
                        )
                    )
                    break
            else:
                for match in _ENTROPY_TOKEN.finditer(line):
                    candidate = match.group(0)
                    if looks_like_secret(candidate, context=line):
                        findings.append(
                            Finding(
                                line_number=line_number,
                                kind="high-entropy string",
                                excerpt=_redact_line(line),
                                rule="high-entropy string",
                            )
                        )
                        break
    return findings


def _detect_sql_insert_credentials(text: str) -> dict[int, list[Finding]]:
    """Recognize credential-name/value string pairs inside SQL INSERT values."""
    findings_by_line: dict[int, list[Finding]] = {}
    for statement in _SQL_INSERT_STATEMENT.finditer(text):
        body = statement.group("body")
        values_match = _SQL_VALUES.search(body)
        if not values_match:
            continue
        values_offset = statement.start("body") + values_match.end()
        values_text = body[values_match.end():]
        for pair in _SQL_STRING_PAIR.finditer(values_text):
            name = _sql_unquote(pair.group("name_literal"))
            if not _SQL_CREDENTIAL_NAME.fullmatch(name):
                continue
            value_literal = pair.group("value_literal")
            value = _sql_unquote(value_literal)
            if not value.strip() or _is_placeholder(name, value):
                continue

            value_start = values_offset + pair.start("value_literal")
            value_end = values_offset + pair.end("value_literal")
            line_number = text.count("\n", 0, value_start) + 1
            line_start = text.rfind("\n", 0, value_start) + 1
            line_end = text.find("\n", value_start)
            if line_end < 0:
                line_end = len(text)
            line = text[line_start:line_end]
            relative_start = value_start - line_start
            relative_end = min(value_end - line_start, len(line))
            excerpt = (line[:relative_start] + "[REDACTED]" + line[relative_end:]).strip()[:240]
            kind = _sql_credential_kind(name)
            findings_by_line.setdefault(line_number, []).append(
                Finding(
                    line_number=line_number,
                    kind=kind,
                    excerpt=excerpt,
                    rule="SQL credential insert",
                )
            )
    return findings_by_line


def _sql_unquote(literal: str) -> str:
    return literal[1:-1].replace("''", "'")


def _sql_credential_kind(name: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "_", name.casefold()).strip("_")
    if "private_key" in normalized:
        return "private key"
    if "password" in normalized or "passwd" in normalized:
        return "password"
    if "access_token" in normalized or "auth_token" in normalized or normalized == "token":
        return "access token"
    if "api_key" in normalized:
        return "API key"
    if "secret_key" in normalized or "secret" in normalized:
        return "secret key"
    return "credential"


def _redact_line(line: str) -> str:
    """Keep useful context while masking likely values on the matched line."""
    redacted = line.strip()
    redacted = _ASSIGNMENT.sub(_redact_assignment, redacted)
    for _, pattern in _RULES:
        redacted = pattern.sub(lambda match: _mask_match(match.group(0)), redacted)
    redacted = _QUOTED_STRING.sub(lambda match: match.group(1) + "[REDACTED]" + match.group(1), redacted)
    redacted = _ENTROPY_TOKEN.sub("[REDACTED]", redacted)
    return redacted[:240]


def _redact_assignment(match: re.Match[str]) -> str:
    """Mask the complete assigned value, including whitespace inside quotes."""
    return (
        match.group("name")
        + match.group("space")
        + match.group("separator")
        + match.group("after")
        + "[REDACTED]"
    )


def _unquote(value: str) -> str:
    if len(value) >= 6 and value[:3] in {"'''", '\"\"\"'} and value[-3:] == value[:3]:
        return value[3:-3]
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '\"'}:
        return value[1:-1]
    return value


def _is_placeholder(name: str, value: str) -> bool:
    """Ignore conventional placeholder labels and values."""
    normalized_name = name.casefold()
    name_is_placeholder = normalized_name.startswith(("your_", "your-", "change_", "change-", "example_", "example-"))
    return name_is_placeholder or bool(_PLACEHOLDER.fullmatch(value.strip()))


def _mask_match(value: str) -> str:
    if "=" in value or ":" in value:
        separator = "=" if "=" in value else ":"
        prefix = value.split(separator, 1)[0] + separator
        return prefix + " [REDACTED]"
    return "[REDACTED CREDENTIAL]"
