from scanner.entropy import looks_like_secret, shannon_entropy


def test_high_entropy_string_is_likely_secret():
    candidate = "A9f!Q2z@L7p#R4x$T8m%"

    assert shannon_entropy(candidate) >= 4.0
    assert looks_like_secret(candidate)


def test_low_entropy_string_is_not_likely_secret():
    candidate = "A" * 32

    assert shannon_entropy(candidate) == 0.0
    assert not looks_like_secret(candidate)


def test_normal_short_string_is_not_likely_secret():
    assert not looks_like_secret("hello")


def test_common_hex_digest_needs_credential_context():
    digest_like = "0123456789abcdef" * 4

    assert not looks_like_secret(digest_like)
    assert looks_like_secret(digest_like, context="API token")


def test_entropy_helper_rejects_low_diversity_long_value():
    assert not looks_like_secret("aB" * 20)
