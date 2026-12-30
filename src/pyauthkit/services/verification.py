"""Email verification: capped issuance, atomic consumption, and owner-chosen passwords."""

from __future__ import annotations

import contextlib
from datetime import datetime
from typing import TYPE_CHECKING

from pyauthkit.codes import CodeAttempt, CodeStore, OneTimeCodeService
from pyauthkit.config import AuthConfig
from pyauthkit.dtos import MessageResponse, ResendRequest, VerifyEmailRequest, VerifyEmailResponse
from pyauthkit.errors import InvalidVerificationCodeError
from pyauthkit.passwords import PasswordHasher, PasswordPolicy
from pyauthkit.ports import AuthUser, EmailSender, UserStore
from pyauthkit.services.email_links import EmailLinks

if TYPE_CHECKING:
    from pyauthkit.container import EmailVerifiedHook

GENERIC_RESEND_MESSAGE = "If this email is awaiting verification, a new code has been sent."


async def issue_verification_code(
    user: AuthUser,
    *,
    codes: OneTimeCodeService,
    email_sender: EmailSender,
    email_links: EmailLinks,
    ttl_minutes: int | None = None,
) -> datetime | None:
    """Issue within the atomic per-user limit and deliver without credentials in URLs."""
    issued = await codes.issue(user, ttl_minutes=ttl_minutes)
    if issued is None:
        return None

    # Avoid exposing delivery failures to the caller; the code can be reissued later.
    with contextlib.suppress(Exception):
        await email_sender.send(
            to=user.email,
            subject="Verify your email",
            body=(
                f"Your verification code is {issued.plain}.\n\n"
                f"Enter it on: {email_links.verify_email()}\n\n"
                f"Expires at {issued.expires_at.isoformat()}.\n\n"
                "If you weren't expecting this, you can ignore this email."
            ),
        )

    return issued.expires_at


class VerifyEmailService:
    """Confirm email ownership and set a password chosen by the verified owner."""

    def __init__(
        self,
        users: UserStore,
        codes: CodeStore,
        hasher: PasswordHasher,
        policy: PasswordPolicy,
        config: AuthConfig,
        on_email_verified: EmailVerifiedHook | None = None,
    ) -> None:
        self._users = users
        self._codes = OneTimeCodeService(codes, config, "email-verification")
        self._hasher = hasher
        self._policy = policy
        self._on_email_verified = on_email_verified

    async def execute(self, payload: VerifyEmailRequest) -> VerifyEmailResponse:
        email = str(payload.email).lower().strip()
        self._policy.validate(payload.password)
        user = await self._users.find_by_email(email)
        if user is None or not user.is_active or user.is_email_verified:
            raise InvalidVerificationCodeError

        # Consume before the account mutation. A persistence or hook failure must not
        # make the same credential reusable; the user can request a fresh code.
        if await self._codes.consume(user, payload.code) is not CodeAttempt.ACCEPTED:
            raise InvalidVerificationCodeError
        user.set_password_hash(await self._hasher.hash(payload.password))
        user.mark_email_verified()
        await self._users.save(user)

        if self._on_email_verified is not None:
            await self._on_email_verified(user)

        return VerifyEmailResponse(verified=True)


class ResendVerificationService:
    """Return a generic response for unknown, ineligible and rate-limited accounts."""

    def __init__(
        self,
        users: UserStore,
        codes: CodeStore,
        email_sender: EmailSender,
        email_links: EmailLinks,
        config: AuthConfig,
    ) -> None:
        self._users = users
        self._codes = OneTimeCodeService(codes, config, "email-verification")
        self._email_sender = email_sender
        self._email_links = email_links

    async def execute(self, payload: ResendRequest) -> MessageResponse:
        email = str(payload.email).lower().strip()
        user = await self._users.find_by_email(email)
        if user is not None and user.is_active and not user.is_email_verified:
            await issue_verification_code(
                user, codes=self._codes, email_sender=self._email_sender, email_links=self._email_links
            )
        return MessageResponse(message=GENERIC_RESEND_MESSAGE)


__all__ = ["GENERIC_RESEND_MESSAGE", "ResendVerificationService", "VerifyEmailService", "issue_verification_code"]
