"""Purpose-bound, expiring recovery credentials with atomic store operations."""

from __future__ import annotations

import hmac
import json
import secrets
import string
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import Lock
from typing import Literal, Protocol
from uuid import uuid4

from pyauthkit.config import AuthConfig
from pyauthkit.errors import AuthConfigError
from pyauthkit.ports import AuthUser

CodePurpose = Literal["email-verification", "password-reset"]


def validate_code_config(config: AuthConfig) -> None:
    """Reject invalid recovery settings before issuing credentials."""
    alphabet = config.one_time_code_alphabet
    length = config.one_time_code_length
    if (
        type(length) is not int
        or not 6 <= length <= 16
        or len(set(alphabet)) != len(alphabet)
        or not set(alphabet).issubset(string.ascii_uppercase + string.digits)
        or len(alphabet) ** length < 1_000_000
    ):
        raise AuthConfigError(
            "Recovery codes require 6-16 characters, distinct uppercase ASCII letters/digits and sufficient entropy"
        )
    for duration in (
        config.verification_code_ttl_minutes,
        config.invite_verification_code_ttl_minutes,
        config.reset_code_ttl_minutes,
        config.verification_resend_window_minutes,
        config.reset_request_window_minutes,
    ):
        if type(duration) is not int or duration <= 0:
            raise AuthConfigError("Recovery code durations must be positive integers")
    for cap in (
        config.max_code_attempts,
        config.max_verification_codes_per_window,
        config.max_reset_codes_per_window,
    ):
        if type(cap) is not int or not 1 <= cap <= 10:
            raise AuthConfigError("Recovery code attempt and issuance limits must be between 1 and 10")

    if config.recovery_secret_key is not None:
        if len(config.recovery_secret_key.encode("utf-8")) < 32 or config.recovery_secret_key == config.secret_key:
            raise AuthConfigError("Recovery secret must be a separate random key of at least 32 bytes")
    elif config.validate_secret and len(config.secret_key.encode("utf-8")) < 32:
        raise AuthConfigError("A strong signing or dedicated recovery secret is required")


def generate_one_time_code(config: AuthConfig) -> str:
    """Generate a code from the configured alphabet and length using secrets."""
    return "".join(secrets.choice(config.one_time_code_alphabet) for _ in range(config.one_time_code_length))


@dataclass(frozen=True)
class OneTimeCode:
    """Stored record. The credential verifier is not a plaintext code."""

    id: str
    user_id: str
    code_hash: str = field(repr=False)
    expires_at: datetime
    attempt_count: int = 0
    used_at: datetime | None = None
    created_at: datetime | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(timezone.utc)) >= self.expires_at

    def is_rate_limited(self, max_attempts: int) -> bool:
        return self.attempt_count >= max_attempts

    @property
    def is_active(self) -> bool:
        return self.used_at is None and not self.is_expired()


class CodeAttempt(str, Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    LIMITED = "limited"


def evaluate_code_attempt(
    code: OneTimeCode,
    submitted_hash: str,
    max_attempts: int,
    now: datetime,
) -> tuple[CodeAttempt, OneTimeCode]:
    """Evaluate and update a record inside the store's atomic transition."""
    if code.used_at is not None or code.is_expired(now):
        return CodeAttempt.REJECTED, code
    if code.is_rate_limited(max_attempts):
        return CodeAttempt.LIMITED, code
    if hmac.compare_digest(code.code_hash, submitted_hash):
        return CodeAttempt.ACCEPTED, replace(code, used_at=now)
    return CodeAttempt.REJECTED, replace(code, attempt_count=code.attempt_count + 1)


class CodeStore(Protocol):
    """Purpose-specific store. Implement transitions atomically across all writers."""

    async def issue(self, code: OneTimeCode, *, window_minutes: int, max_codes: int) -> OneTimeCode | None:
        """Within one transaction: enforce per-user window, supersede active codes, insert."""
        ...

    async def find_latest_active(self, user_id: str) -> OneTimeCode | None:
        """Read the current active code. Never treat this read alone as authorization."""
        ...

    async def attempt(self, code_id: str, submitted_hash: str, *, max_attempts: int) -> CodeAttempt:
        """Atomically recheck state/expiry, compare verifier, count failure or consume."""
        ...

    async def invalidate_active(self, user_id: str) -> None:
        """Invalidate outstanding codes, serialized with issuance."""
        ...


class InMemoryCodeStore:
    """Process-local store for development and tests only."""

    def __init__(self) -> None:
        self._codes: dict[str, OneTimeCode] = {}
        self._lock = Lock()

    async def issue(self, code: OneTimeCode, *, window_minutes: int, max_codes: int) -> OneTimeCode | None:
        with self._lock:
            now = datetime.now(timezone.utc)
            since = now - timedelta(minutes=window_minutes)
            issued = sum(
                1
                for record in self._codes.values()
                if record.user_id == code.user_id and record.created_at is not None and record.created_at >= since
            )
            if issued >= max_codes:
                return None
            if code.id in self._codes:
                raise ValueError("Duplicate one-time code identifier")
            self._invalidate(code.user_id, now)
            created = replace(code, attempt_count=0, used_at=None, created_at=now)
            self._codes[code.id] = created
            return created

    async def find_latest_active(self, user_id: str) -> OneTimeCode | None:
        with self._lock:
            active = [code for code in self._codes.values() if code.user_id == user_id and code.is_active]
            return max(
                active, key=lambda code: code.created_at or datetime.min.replace(tzinfo=timezone.utc), default=None
            )

    async def attempt(self, code_id: str, submitted_hash: str, *, max_attempts: int) -> CodeAttempt:
        with self._lock:
            code = self._codes.get(code_id)
            if code is None:
                return CodeAttempt.REJECTED
            result, updated = evaluate_code_attempt(code, submitted_hash, max_attempts, datetime.now(timezone.utc))
            self._codes[code_id] = updated
            return result

    async def invalidate_active(self, user_id: str) -> None:
        with self._lock:
            self._invalidate(user_id, datetime.now(timezone.utc))

    def _invalidate(self, user_id: str, now: datetime) -> None:
        for code_id, code in self._codes.items():
            if code.user_id == user_id and code.used_at is None and not code.is_expired(now):
                self._codes[code_id] = replace(code, used_at=now)


@dataclass(frozen=True)
class IssuedCode:
    """Transient delivery value; never persist or log it."""

    plain: str = field(repr=False)
    expires_at: datetime


class OneTimeCodeService:
    """Bind HMAC verifiers to the code, purpose, account, email and session version."""

    def __init__(self, store: CodeStore, config: AuthConfig, purpose: CodePurpose) -> None:
        validate_code_config(config)
        if purpose not in ("email-verification", "password-reset"):
            raise AuthConfigError("Unknown recovery code purpose")
        self._store = store
        self._config = config
        self._purpose = purpose
        # Domain-separate the verifier key even when using the signing-key fallback.
        source_key = config.recovery_secret_key or config.secret_key
        self._key = hmac.digest(source_key.encode("utf-8"), b"pyauthkit/recovery-code/v1", "sha256")

    def _verifier(self, code_id: str, user: AuthUser, plain: str) -> str:
        message = json.dumps(
            ["v1", self._purpose, code_id, user.id, user.email, user.token_version, plain],
            separators=(",", ":"),
        ).encode("utf-8")
        return "hmac-sha256:v1:" + hmac.digest(self._key, message, "sha256").hex()

    async def issue(self, user: AuthUser, *, ttl_minutes: int | None = None) -> IssuedCode | None:
        if self._purpose == "email-verification":
            ttl = self._config.verification_code_ttl_minutes
            window = self._config.verification_resend_window_minutes
            cap = self._config.max_verification_codes_per_window
        else:
            ttl = self._config.reset_code_ttl_minutes
            window = self._config.reset_request_window_minutes
            cap = self._config.max_reset_codes_per_window
        if ttl_minutes is not None:
            if (
                self._purpose != "email-verification"
                or type(ttl_minutes) is not int
                or not 0 < ttl_minutes <= self._config.invite_verification_code_ttl_minutes
            ):
                raise AuthConfigError("Invalid recovery code lifetime")
            ttl = ttl_minutes
        plain = generate_one_time_code(self._config)
        code_id = str(uuid4())
        record = OneTimeCode(
            id=code_id,
            user_id=user.id,
            code_hash=self._verifier(code_id, user, plain),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl),
        )
        stored = await self._store.issue(record, window_minutes=window, max_codes=cap)
        if stored is None:
            return None
        return IssuedCode(plain, stored.expires_at)

    async def consume(self, user: AuthUser, submitted: str) -> CodeAttempt:
        record = await self._store.find_latest_active(user.id)
        if record is None:
            return CodeAttempt.REJECTED
        # Reject malformed inputs without feeding unbounded data to HMAC; still count a guess.
        normalized = submitted.strip().upper() if len(submitted) <= 16 and submitted.isascii() else ""
        if len(normalized) != self._config.one_time_code_length or any(
            char not in self._config.one_time_code_alphabet for char in normalized
        ):
            normalized = ""
        return await self._store.attempt(
            record.id,
            self._verifier(record.id, user, normalized),
            max_attempts=self._config.max_code_attempts,
        )


__all__ = [
    "CodeAttempt",
    "CodePurpose",
    "CodeStore",
    "InMemoryCodeStore",
    "IssuedCode",
    "OneTimeCode",
    "OneTimeCodeService",
    "evaluate_code_attempt",
    "generate_one_time_code",
    "validate_code_config",
]
