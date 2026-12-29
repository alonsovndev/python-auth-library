"""Bounded, asynchronous password hashing and policy.

New credentials use Argon2id with a unique salt from argon2-cffi. Legacy bcrypt
hashes remain verifiable; they are never silently truncated or rewritten.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable
from threading import BoundedSemaphore
from typing import Protocol, runtime_checkable

from argon2 import PasswordHasher as Argon2Hasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type

from pyauthkit.config import DEFAULT_MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH
from pyauthkit.errors import AuthConfigError, PasswordPolicyError

_BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")
_BCRYPT_MAX_BYTES = 72

# A small local baseline, not a substitute for a maintained compromised-password corpus.
_COMMON_PASSWORDS = frozenset(
    {"passwordpassword", "123456789012345", "qwertyuiopasdfgh", "iloveyouiloveyou", "password12345678"}
)


@runtime_checkable
class PasswordHasher(Protocol):
    """Hashing strategy used for passwords and legacy one-time codes."""

    async def hash(self, plain: str) -> str:
        """Hash a plain-text secret."""
        ...

    async def verify(self, plain: str, hashed: str) -> bool:
        """Check a plain-text secret against a hash."""
        ...


class BcryptPasswordHasher:
    """Legacy bcrypt adapter. Explicitly rejects inputs beyond bcrypt's byte limit."""

    async def hash(self, plain: str) -> str:
        """Hash a legacy-compatible password without silent truncation."""
        try:
            raw = plain.encode("utf-8")
        except UnicodeError as exc:
            raise PasswordPolicyError("Password must be valid Unicode") from exc
        if len(raw) > _BCRYPT_MAX_BYTES:
            raise PasswordPolicyError("Legacy bcrypt passwords must be at most 72 UTF-8 bytes")

        def _hash() -> str:
            import bcrypt

            return bcrypt.hashpw(raw, bcrypt.gensalt()).decode("utf-8")

        return await asyncio.to_thread(_hash)

    async def verify(self, plain: str, hashed: str) -> bool:
        """Return False for invalid, malformed, or over-limit legacy credentials."""
        try:
            raw = plain.encode("utf-8")
        except UnicodeError:
            return False
        if len(raw) > _BCRYPT_MAX_BYTES:
            return False

        def _verify() -> bool:
            import bcrypt

            return bcrypt.checkpw(raw, hashed.encode("utf-8"))

        try:
            return await asyncio.to_thread(_verify)
        except ValueError:
            return False


class Argon2idPasswordHasher:
    """Default password hasher, using argon2-cffi and a read-only bcrypt fallback.

    The per-instance worker semaphore bounds memory-heavy operations even if an
    awaiting request is cancelled. Share one instance across a worker process and
    apply request admission/rate limits in the host.
    """

    def __init__(self) -> None:
        self._argon2 = Argon2Hasher(type=Type.ID)
        self._bcrypt = BcryptPasswordHasher()
        self._work_slots = BoundedSemaphore(2)

    async def hash(self, plain: str) -> str:
        if len(plain) > MAX_PASSWORD_LENGTH:
            raise PasswordPolicyError(f"Passwords must be at most {MAX_PASSWORD_LENGTH} characters")

        def _hash() -> str:
            with self._work_slots:
                try:
                    return self._argon2.hash(plain)
                except UnicodeError as exc:
                    raise PasswordPolicyError("Password must be valid Unicode") from exc

        return await asyncio.to_thread(_hash)

    async def verify(self, plain: str, hashed: str) -> bool:
        if len(plain) > MAX_PASSWORD_LENGTH:
            return False
        if hashed.startswith(_BCRYPT_PREFIXES):
            return await self._bcrypt.verify(plain, hashed)
        if not hashed.startswith("$argon2id$"):
            return False

        def _verify() -> bool:
            with self._work_slots:
                try:
                    return self._argon2.verify(hashed, plain)
                except (InvalidHashError, VerificationError, UnicodeError):
                    return False

        return await asyncio.to_thread(_verify)

    async def verify_and_upgrade(self, plain: str, hashed: str) -> tuple[bool, str | None]:
        """Return an Argon2id replacement only after verifying a legacy bcrypt hash.

        The host must persist the replacement using an atomic compare-and-set of
        the original stored hash. Never overwrite a concurrently reset password.
        Existing Argon2id hashes are not downgraded to different work factors.
        """
        if not await self.verify(plain, hashed):
            return False, None
        if hashed.startswith(_BCRYPT_PREFIXES):
            return True, await self.hash(plain)
        return True, None


class PasswordPolicy:
    """Length-first policy with a host-supplied local compromised-password blocklist.

    Composition rules are disabled by default. Legacy applications may explicitly
    retain them while migrating; new applications should use passphrases.
    """

    def __init__(
        self,
        *,
        min_length: int = DEFAULT_MIN_PASSWORD_LENGTH,
        require_letter: bool = False,
        require_digit: bool = False,
        blocked_passwords: Iterable[str] = (),
    ) -> None:
        if type(min_length) is not int or not 8 <= min_length <= MAX_PASSWORD_LENGTH:
            raise AuthConfigError(f"Password minimum length must be between 8 and {MAX_PASSWORD_LENGTH}")
        self.min_length = min_length
        self.require_letter = require_letter
        self.require_digit = require_digit
        self._blocked_passwords = _COMMON_PASSWORDS.union(password.casefold() for password in blocked_passwords)

    def validate(self, password: str) -> None:
        """Raise :class:`PasswordPolicyError` if a new password is unacceptable."""
        if len(password) < self.min_length:
            raise PasswordPolicyError(f"Password must be at least {self.min_length} characters long")
        if len(password) > MAX_PASSWORD_LENGTH:
            raise PasswordPolicyError(f"Passwords must be at most {MAX_PASSWORD_LENGTH} characters")
        try:
            password.encode("utf-8")
        except UnicodeError as exc:
            raise PasswordPolicyError("Password must be valid Unicode") from exc
        if not password.strip() or password.casefold() in self._blocked_passwords:
            raise PasswordPolicyError("Choose a less common password")
        if self.require_letter and not re.search(r"[a-zA-Z]", password):
            raise PasswordPolicyError("Password must contain at least one letter")
        if self.require_digit and not re.search(r"\d", password):
            raise PasswordPolicyError("Password must contain at least one digit")


__all__ = ["Argon2idPasswordHasher", "BcryptPasswordHasher", "PasswordHasher", "PasswordPolicy"]
