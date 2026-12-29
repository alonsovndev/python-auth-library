"""Password hashing, bounded inputs, and legacy migration."""

from __future__ import annotations

import pytest

from pyauthkit import Argon2idPasswordHasher, AuthConfig, BcryptPasswordHasher, PasswordPolicy
from pyauthkit.config import MAX_PASSWORD_LENGTH
from pyauthkit.errors import AuthConfigError, PasswordPolicyError

PASSWORD = "correct horse test staple"


@pytest.mark.parametrize(
    "password",
    ["short1", "alllowercase", "12345678", "PASSWORDPASSWORD", " " * 15, "a" * (MAX_PASSWORD_LENGTH + 1)],
)
def test_policy_rejects_weak_or_overlong_passwords(password: str) -> None:
    with pytest.raises(PasswordPolicyError):
        PasswordPolicy().validate(password)


@pytest.mark.parametrize("password", [PASSWORD, "long passphrase without digits", "🔒" * 64, "a" * MAX_PASSWORD_LENGTH])
def test_policy_accepts_passphrases(password: str) -> None:
    PasswordPolicy().validate(password)


def test_host_blocklist_and_legacy_composition_rules() -> None:
    policy = PasswordPolicy(blocked_passwords=[PASSWORD])
    with pytest.raises(PasswordPolicyError):
        policy.validate(PASSWORD.upper())

    legacy = PasswordPolicy(min_length=8, require_letter=True, require_digit=True)
    legacy.validate("abcd1234")
    for weak in ("alllowercase", "12345678"):
        with pytest.raises(PasswordPolicyError):
            legacy.validate(weak)


@pytest.mark.parametrize("minimum", [0, 7, MAX_PASSWORD_LENGTH + 1])
def test_invalid_minimum_rejected(minimum: int) -> None:
    with pytest.raises(AuthConfigError):
        PasswordPolicy(min_length=minimum)


def test_single_factor_default_is_fifteen() -> None:
    assert AuthConfig(secret_key="test-only").min_password_length == 15
    assert PasswordPolicy().min_length == 15


@pytest.mark.asyncio
async def test_argon2id_hash_then_verify() -> None:
    hasher = Argon2idPasswordHasher()
    hashed = await hasher.hash(PASSWORD)
    assert hashed.startswith("$argon2id$")
    assert hashed != await hasher.hash(PASSWORD)
    assert await hasher.verify(PASSWORD, hashed)
    assert not await hasher.verify("wrong password", hashed)
    assert await hasher.verify_and_upgrade(PASSWORD, hashed) == (True, None)


@pytest.mark.asyncio
async def test_argon2id_accepts_long_unicode_and_rejects_over_limit() -> None:
    hasher = Argon2idPasswordHasher()
    plain = "🔒" * 64
    hashed = await hasher.hash(plain)
    assert await hasher.verify(plain, hashed)
    with pytest.raises(PasswordPolicyError):
        await hasher.hash("a" * (MAX_PASSWORD_LENGTH + 1))
    assert not await hasher.verify("a" * (MAX_PASSWORD_LENGTH + 1), hashed)


@pytest.mark.asyncio
async def test_legacy_bcrypt_verifies_and_can_be_upgraded() -> None:
    legacy = BcryptPasswordHasher()
    hasher = Argon2idPasswordHasher()
    hashed = await legacy.hash(PASSWORD)
    assert hashed != PASSWORD
    assert await legacy.verify(PASSWORD, hashed)
    assert await hasher.verify(PASSWORD, hashed)
    assert await hasher.verify_and_upgrade("wrong password", hashed) == (False, None)

    verified, replacement = await hasher.verify_and_upgrade(PASSWORD, hashed)
    assert verified and replacement is not None
    assert replacement.startswith("$argon2id$")
    assert await hasher.verify(PASSWORD, replacement)


@pytest.mark.asyncio
async def test_bcrypt_byte_limit_is_enforced_for_multibyte_input() -> None:
    hasher = BcryptPasswordHasher()
    valid = "é" * 36
    hashed = await hasher.hash(valid)
    assert await hasher.verify(valid, hashed)
    with pytest.raises(PasswordPolicyError):
        await hasher.hash(valid + "a")
    assert not await hasher.verify(valid + "a", hashed)
    assert not await Argon2idPasswordHasher().verify(valid + "a", hashed)


@pytest.mark.asyncio
async def test_verify_returns_false_on_garbage_or_incorrect_hash() -> None:
    assert not await BcryptPasswordHasher().verify(PASSWORD, "not-a-bcrypt-hash")
    assert not await Argon2idPasswordHasher().verify(PASSWORD, "not-a-password-hash")
    assert not await Argon2idPasswordHasher().verify(PASSWORD, "$argon2id$invalid")


def test_sensitive_passwords_are_not_in_object_representations() -> None:
    from pyauthkit import LoginRequest, RegisterRequest, RegistrationData, ResetPasswordRequest, VerifyEmailRequest

    secret = PASSWORD
    assert secret not in repr(LoginRequest(email="user@example.com", password=secret))
    assert secret not in repr(RegisterRequest(email="user@example.com", password=secret, display_name="User"))
    assert secret not in repr(VerifyEmailRequest(email="user@example.com", code="ABCDEF", password=secret))
    assert secret not in repr(ResetPasswordRequest(email="user@example.com", code="ABCDEF", new_password=secret))
    assert secret not in repr(RegistrationData(email="user@example.com", password=secret, display_name="User"))
