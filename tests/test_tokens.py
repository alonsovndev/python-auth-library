"""TokenService: issuance, type separation, claim handling and secret validation."""

from __future__ import annotations

from datetime import datetime, timezone

import jwt
import pytest

from pyauthkit import AuthConfig, TokenService
from pyauthkit.errors import AuthConfigError


@pytest.fixture
def service() -> TokenService:
    return TokenService(AuthConfig(secret_key="a" * 32, validate_secret=False))


def test_access_token_round_trip(service: TokenService) -> None:
    payload = service.decode_access_token(service.create_access_token("u1", "a@b.com", "member"))
    assert payload["sub"] == "u1"
    assert payload["email"] == "a@b.com"
    assert payload["role"] == "member"
    assert payload["type"] == "access"


def test_refresh_token_round_trip(service: TokenService) -> None:
    payload = service.decode_refresh_token(service.create_refresh_token("u1", "a@b.com", "member", token_version=3))
    assert payload["type"] == "refresh"
    assert payload["tv"] == 3


def test_refresh_token_rejected_as_access(service: TokenService) -> None:
    token = service.create_refresh_token("u1", "a@b.com", "member")
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_access_token(token)


def test_access_token_rejected_as_refresh(service: TokenService) -> None:
    token = service.create_access_token("u1", "a@b.com", "member")
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_refresh_token(token)


def test_extra_claims_are_embedded(service: TokenService) -> None:
    token = service.create_access_token("u1", "a@b.com", "member", extra_claims={"tenant": "t1"})
    assert service.decode_access_token(token)["tenant"] == "t1"


def test_get_token_expiry_is_in_the_future(service: TokenService) -> None:
    token = service.create_refresh_token("u1", "a@b.com", "member")
    assert service.get_token_expiry(token) > datetime.now(timezone.utc)


def test_short_secret_rejected() -> None:
    with pytest.raises(AuthConfigError):
        TokenService(AuthConfig(secret_key="too-short"))


def test_weak_secret_rejected() -> None:
    with pytest.raises(AuthConfigError):
        TokenService(AuthConfig(secret_key="changeme"))


def test_audience_mismatch_rejected() -> None:
    issuer = TokenService(AuthConfig(secret_key="a" * 32, audience="one", validate_secret=False))
    verifier = TokenService(AuthConfig(secret_key="a" * 32, audience="two", validate_secret=False))
    token = issuer.create_access_token("u1", "a@b.com", "member")
    with pytest.raises(jwt.InvalidTokenError):
        verifier.decode_access_token(token)


@pytest.mark.parametrize(
    "claim", ["sub", "email", "role", "type", "exp", "iat", "nbf", "iss", "aud", "tv", "jti", "remember_me"]
)
def test_extra_claims_cannot_replace_reserved_claims(service: TokenService, claim: str) -> None:
    with pytest.raises(AuthConfigError):
        service.create_access_token("u1", "a@b.com", "member", extra_claims={claim: "custom"})
    with pytest.raises(AuthConfigError):
        service.create_refresh_token("u1", "a@b.com", "member", extra_claims={claim: "custom"})


@pytest.mark.parametrize("purpose", [None, "verification", "refresh", ""])
def test_access_requires_explicit_purpose(service: TokenService, purpose: str | None) -> None:
    claims = service.decode_access_token(service.create_access_token("u1", "a@b.com", "member"))
    if purpose is None:
        del claims["type"]
    else:
        claims["type"] = purpose
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    ("claim", "value"),
    [("sub", ""), ("email", ""), ("role", 123), ("exp", "9999999999"), ("iat", None)],
)
def test_invalid_identity_or_timestamp_claim_is_rejected(service: TokenService, claim: str, value: object) -> None:
    claims = service.decode_access_token(service.create_access_token("u1", "a@b.com", "member"))
    claims[claim] = value
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(("claim", "value"), [("jti", ""), ("tv", -1), ("tv", True), ("remember_me", "false")])
def test_refresh_requires_valid_session_claims(service: TokenService, claim: str, value: object) -> None:
    claims = service.decode_refresh_token(service.create_refresh_token("u1", "a@b.com", "member"))
    claims[claim] = value
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_refresh_token(token)


@pytest.mark.parametrize("claim", ["jti", "tv", "remember_me", "email", "role"])
def test_missing_refresh_claim_is_rejected(service: TokenService, claim: str) -> None:
    claims = service.decode_refresh_token(service.create_refresh_token("u1", "a@b.com", "member"))
    del claims[claim]
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_refresh_token(token)


@pytest.mark.parametrize(
    "overrides",
    [
        {"algorithm": "none"},
        {"algorithm": "RS256"},
        {"algorithm": "HS512", "validate_secret": True},
        {"audience": ""},
        {"issuer": " "},
        {"access_expiration_minutes": 0},
        {"remember_me_expiration_minutes": -1},
    ],
)
def test_invalid_token_configuration_rejected(overrides: dict[str, object]) -> None:
    options = {"secret_key": "a" * 32, "validate_secret": False}
    with pytest.raises(AuthConfigError):
        TokenService(AuthConfig(**{**options, **overrides}))


def test_config_repr_does_not_expose_key() -> None:
    secret = "private-test-key-" * 4
    assert secret not in repr(AuthConfig(secret_key=secret))


def test_noncanonical_token_encoding_is_rejected(service: TokenService) -> None:
    token = service.create_refresh_token("u1", "a@b.com", "member")
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_refresh_token(token + "=")


def test_expired_token_is_rejected(service: TokenService) -> None:
    claims = service.decode_access_token(service.create_access_token("u1", "a@b.com", "member"))
    claims["exp"] = 1
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.ExpiredSignatureError):
        service.decode_access_token(token)


def test_unrepresentable_expiry_is_rejected(service: TokenService) -> None:
    claims = service.decode_refresh_token(service.create_refresh_token("u1", "a@b.com", "member"))
    claims["exp"] = 10**30
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_refresh_token(token)


def test_malformed_jwt_is_rejected(service: TokenService) -> None:
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_access_token("malformed")


def test_issuer_mismatch_rejected(service: TokenService) -> None:
    claims = service.decode_access_token(service.create_access_token("u1", "a@b.com", "member"))
    claims["iss"] = "untrusted"
    token = jwt.encode(claims, service.config.secret_key, algorithm=service.config.algorithm)
    with pytest.raises(jwt.InvalidTokenError):
        service.decode_access_token(token)
