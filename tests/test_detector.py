from scanner.detector import detect_secrets
import base64


def test_detects_synthetic_aws_api_key():
    fake_key = "AKIA1234567890ABCDEF"

    findings = detect_secrets(f'api_key = "{fake_key}"')

    assert findings
    assert any(finding.kind in {"AWS access key", "credential assignment"} for finding in findings)


def test_aws_key_assignment_is_reported_once_with_specific_type():
    fake_key = "AKIA1234567890ABCDEF"

    findings = detect_secrets(f'api_key = "{fake_key}"')

    assert len(findings) == 1
    assert findings[0].kind == "AWS access key"
    assert findings[0].line_number == 1
    assert fake_key not in findings[0].excerpt


def test_distinct_api_key_and_password_assignments_are_preserved():
    source = 'api_key = "synthetic-api-value"; password = "synthetic-password-value"'

    findings = detect_secrets(source)

    assert len(findings) == 2
    assert [finding.line_number for finding in findings] == [1, 1]
    assert all(finding.kind == "credential assignment" for finding in findings)
    assert all("synthetic-api-value" not in finding.excerpt for finding in findings)
    assert all("synthetic-password-value" not in finding.excerpt for finding in findings)


def test_multiple_distinct_specific_secrets_on_one_line_are_preserved():
    aws_key = "AKIA1234567890ABCDEF"
    github_token = "ghp_" + "A" * 30
    source = f'api_key = "{aws_key}"; token = "{github_token}"'

    findings = detect_secrets(source)

    assert [finding.kind for finding in findings] == ["AWS access key", "GitHub token"]
    assert [finding.line_number for finding in findings] == [1, 1]
    assert all(aws_key not in finding.excerpt for finding in findings)
    assert all(github_token not in finding.excerpt for finding in findings)


def test_detects_password_assignment():
    findings = detect_secrets('password = "synthetic-demo-password"')

    assert findings
    assert any(finding.kind == "credential assignment" for finding in findings)


def test_safe_code_does_not_trigger_detection():
    source = "def greet(name):\n    return f'Hello, {name}!'\n"

    assert detect_secrets(source) == []


def test_detected_credentials_are_redacted_from_excerpt():
    fake_password = "synthetic-demo-password"
    findings = detect_secrets(f'password = "{fake_password}"')

    assert findings
    assert all(fake_password not in finding.excerpt for finding in findings)
    assert all("[REDACTED]" in finding.excerpt for finding in findings)


def test_multiword_password_is_fully_redacted():
    fake_password = "alpha beta gamma"
    findings = detect_secrets(f'db_password = "{fake_password}"')

    assert findings
    assert all(fake_password not in finding.excerpt for finding in findings)
    assert all("alpha" not in finding.excerpt for finding in findings)
    assert all("beta" not in finding.excerpt for finding in findings)
    assert all("gamma" not in finding.excerpt for finding in findings)
    assert all("[REDACTED]" in finding.excerpt for finding in findings)


def test_multiword_secret_is_fully_redacted():
    fake_secret = "omega phrase value"
    findings = detect_secrets(f'client_secret = "{fake_secret}"')

    assert findings
    assert all(fake_secret not in finding.excerpt for finding in findings)
    assert all("omega" not in finding.excerpt for finding in findings)
    assert all("phrase" not in finding.excerpt for finding in findings)
    assert all("value" not in finding.excerpt for finding in findings)
    assert all("[REDACTED]" in finding.excerpt for finding in findings)


def test_detects_common_underscored_credential_names():
    for source in (
        'db_password = "synthetic-db-password"',
        'client_secret = "synthetic-client-secret"',
        'private_key = "synthetic-private-key"',
        'token = "synthetic-token-value"',
        'credential = "synthetic-credential-value"',
    ):
        findings = detect_secrets(source)

        assert any(finding.kind == "credential assignment" for finding in findings), source


def test_ignores_obvious_credential_placeholders():
    for source in (
        'api_key = "YOUR_API_KEY"',
        'token = "CHANGE_ME"',
        'YOUR_API_KEY = "placeholder-value"',
    ):
        assert detect_secrets(source) == []


def test_entropy_detection_uses_quoted_secret_context():
    candidate = "A9f!Q2z@L7p#R4x$T8m%"
    findings = detect_secrets(f'config_value = "{candidate}"  # API token')

    assert any(finding.kind == "high-entropy string" for finding in findings)
    assert all(candidate not in finding.excerpt for finding in findings)


def test_entropy_detection_uses_unquoted_secret_context():
    candidate = base64.b64encode(b"synthetic unquoted token payload 123456789").decode("ascii")
    findings = detect_secrets(f"config_value = {candidate}  # authorization value")

    assert any(finding.kind == "high-entropy string" for finding in findings)
    assert all(candidate not in finding.excerpt for finding in findings)


def test_entropy_detection_handles_synthetic_base64_in_context():
    candidate = base64.b64encode(b"synthetic credential payload for unit tests 123456789").decode("ascii")
    findings = detect_secrets(f'config_value = "{candidate}"  # credential payload')

    assert any(finding.kind == "high-entropy string" for finding in findings)
    assert all(candidate not in finding.excerpt for finding in findings)


def test_uncontextualized_random_identifier_is_not_reported():
    candidate = "A9f!Q2z@L7p#R4x$T8m%"

    assert detect_secrets(f'request_id = "{candidate}"') == []


def test_uncontextualized_digest_is_not_reported():
    digest_like = "0123456789abcdef" * 4

    assert detect_secrets(f'checksum = "{digest_like}"') == []


def test_triple_quoted_documentation_is_not_mistaken_for_entropy_secret():
    source = '"""Example source with no credential values or tokens, just ordinary explanatory documentation."""'

    assert detect_secrets(source) == []


def test_triple_quoted_contextual_credential_is_detected_and_redacted():
    fake_secret = "synthetic multiword triple quoted secret"
    findings = detect_secrets(f'api_key = """{fake_secret}"""')

    assert findings
    assert all(fake_secret not in finding.excerpt for finding in findings)
    assert all("[REDACTED]" in finding.excerpt for finding in findings)


def test_sql_insert_api_key_is_classified_and_redacted_on_value_line():
    fake_key = "sk_test_FAKE8xP2mQ9vL4nR7zK"
    sql = (
        "INSERT INTO AppConfig (ConfigName, ConfigValue)\n"
        f"VALUES ('API_KEY', '{fake_key}');\n"
    )

    findings = detect_secrets(sql)

    api_key_findings = [finding for finding in findings if finding.kind == "API key"]
    assert len(api_key_findings) == 1
    assert api_key_findings[0].line_number == 2
    assert fake_key not in api_key_findings[0].excerpt
    assert "[REDACTED]" in api_key_findings[0].excerpt


def test_sql_insert_recognizes_common_credential_names():
    expected_types = {
        "API_KEY": "API key",
        "SECRET_KEY": "secret key",
        "ACCESS_TOKEN": "access token",
        "PASSWORD": "password",
    }

    for name, expected_type in expected_types.items():
        findings = detect_secrets(
            f"INSERT INTO AppConfig (ConfigName, ConfigValue) VALUES ('{name}', 'synthetic-value-123');"
        )

        assert any(finding.kind == expected_type for finding in findings), name


def test_safe_sql_insert_values_do_not_trigger_credential_detection():
    safe_sql = (
        "INSERT INTO AppConfig (ConfigName, ConfigValue) VALUES ('THEME', 'dark');\n"
        "INSERT INTO AuditLog (EventName, EventValue) VALUES ('LOGIN', 'user signed in');\n"
        "INSERT INTO AppConfig (ConfigName, ConfigValue) VALUES ('API_KEY', 'CHANGE_ME');\n"
    )

    assert detect_secrets(safe_sql) == []
