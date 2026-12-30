"""Recovery verifiers and atomic in-memory store transitions."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from conftest import FakeUser
from pyauthkit import AuthConfig, AuthConfigError, CodeAttempt, InMemoryCodeStore, OneTimeCode, OneTimeCodeService


@pytest.mark.parametrize(
    "changes",
    [
        {"one_time_code_length": 5},
        {"one_time_code_length": 17},
        {"one_time_code_alphabet": "AAABCD"},
        {"one_time_code_alphabet": "abcdefghijk"},
        {"one_time_code_alphabet": "AB"},
        {"max_code_attempts": 0},
        {"max_reset_codes_per_window": 11},
        {"verification_resend_window_minutes": 0},
        {"recovery_secret_key": "short"},
    ],
)
def test_invalid_config_rejected(config: AuthConfig, changes: dict[str, object]) -> None:
    with pytest.raises(AuthConfigError):
        OneTimeCodeService(InMemoryCodeStore(), replace(config, **changes), "password-reset")


@pytest.mark.asyncio
async def test_keyed_verifier_is_purpose_user_and_code_bound(config: AuthConfig) -> None:
    config = replace(config, recovery_secret_key="k" * 32)
    store = InMemoryCodeStore()
    user = FakeUser(id="user-1", email="owner@example.com")
    verification = OneTimeCodeService(store, config, "email-verification")
    reset = OneTimeCodeService(store, config, "password-reset")

    first = await verification.issue(user)
    assert first is not None
    record = await store.find_latest_active(user.id)
    assert record is not None
    assert record.code_hash.startswith("hmac-sha256:v1:")
    assert first.plain not in record.code_hash
    assert first.plain not in repr(first)
    assert record.code_hash not in repr(record)
    assert config.recovery_secret_key not in repr(config)
    assert await reset.consume(user, first.plain) is CodeAttempt.REJECTED
    assert await verification.consume(FakeUser(id="other", email=user.email), first.plain) is CodeAttempt.REJECTED
    assert await verification.consume(replace(user, email="changed@example.com"), first.plain) is CodeAttempt.REJECTED
    assert await verification.consume(replace(user, token_version=1), first.plain) is CodeAttempt.REJECTED

    second = await verification.issue(user)
    assert second is not None
    newer = await store.find_latest_active(user.id)
    assert newer is not None and newer.id != record.id and newer.code_hash != record.code_hash
    assert await store.attempt(record.id, record.code_hash, max_attempts=5) is CodeAttempt.REJECTED
    assert await verification.consume(user, second.plain.lower()) is CodeAttempt.ACCEPTED
    assert await verification.consume(user, second.plain) is CodeAttempt.REJECTED


@pytest.mark.asyncio
async def test_issuance_cap_is_atomic_and_preserves_current_code(config: AuthConfig) -> None:
    store = InMemoryCodeStore()
    service = OneTimeCodeService(store, replace(config, max_reset_codes_per_window=2), "password-reset")
    user = FakeUser(id="user-1", email="owner@example.com")
    issued = await asyncio.gather(*(service.issue(user) for _ in range(8)))
    assert sum(code is not None for code in issued) == 2
    current = await store.find_latest_active(user.id)
    assert current is not None
    assert await service.issue(user) is None
    assert (await store.find_latest_active(user.id)) == current
    assert await store.attempt(current.id, current.code_hash, max_attempts=5) is CodeAttempt.ACCEPTED


@pytest.mark.asyncio
async def test_parallel_guesses_count_without_lost_updates(config: AuthConfig) -> None:
    store = InMemoryCodeStore()
    service = OneTimeCodeService(store, replace(config, max_code_attempts=3), "password-reset")
    user = FakeUser(id="user-1", email="owner@example.com")
    issued = await service.issue(user)
    assert issued is not None
    results = await asyncio.gather(*(service.consume(user, "!") for _ in range(8)))
    assert results.count(CodeAttempt.REJECTED) == 3
    assert results.count(CodeAttempt.LIMITED) == 5
    record = await store.find_latest_active(user.id)
    assert record is not None and record.attempt_count == 3
    assert await service.consume(user, issued.plain) is CodeAttempt.LIMITED


@pytest.mark.asyncio
async def test_concurrent_consumption_and_invalidation(config: AuthConfig) -> None:
    store = InMemoryCodeStore()
    service = OneTimeCodeService(store, config, "email-verification")
    user = FakeUser(id="user-1", email="owner@example.com")
    code = await service.issue(user)
    assert code is not None
    results = await asyncio.gather(*(service.consume(user, code.plain) for _ in range(8)))
    assert results.count(CodeAttempt.ACCEPTED) == 1
    assert results.count(CodeAttempt.REJECTED) == 7

    assert await service.issue(user, ttl_minutes=10) is not None
    record = await store.find_latest_active(user.id)
    assert record is not None
    await store.invalidate_active(user.id)
    assert await store.attempt(record.id, record.code_hash, max_attempts=5) is CodeAttempt.REJECTED


@pytest.mark.asyncio
async def test_expired_and_legacy_records_cannot_be_consumed(config: AuthConfig) -> None:
    store = InMemoryCodeStore()
    user = FakeUser(id="user-1", email="owner@example.com")
    expired = OneTimeCode(str(uuid4()), user.id, "legacy-verifier", datetime.now(timezone.utc) - timedelta(minutes=1))
    await store.issue(expired, window_minutes=10, max_codes=5)
    assert await store.attempt(expired.id, expired.code_hash, max_attempts=5) is CodeAttempt.REJECTED
    assert await store.attempt("missing", "test-verifier", max_attempts=5) is CodeAttempt.REJECTED

    legacy = replace(expired, id=str(uuid4()), expires_at=datetime.now(timezone.utc) + timedelta(minutes=1))
    await store.issue(legacy, window_minutes=10, max_codes=5)
    service = OneTimeCodeService(store, config, "password-reset")
    assert await service.consume(user, "ABCDEF") is CodeAttempt.REJECTED
    with pytest.raises(AuthConfigError):
        await service.issue(user, ttl_minutes=10)


@pytest.mark.asyncio
async def test_dedicated_secret_rotation_rejects_old_code(config: AuthConfig) -> None:
    store = InMemoryCodeStore()
    user = FakeUser(id="user-1", email="owner@example.com")
    first = OneTimeCodeService(store, replace(config, recovery_secret_key="a" * 32), "password-reset")
    issued = await first.issue(user)
    assert issued is not None
    rotated = OneTimeCodeService(store, replace(config, recovery_secret_key="b" * 32), "password-reset")
    assert await rotated.consume(user, issued.plain) is CodeAttempt.REJECTED
