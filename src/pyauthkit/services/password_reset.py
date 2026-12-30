"""Password reset via purpose-bound emailed one-time codes."""

from __future__ import annotations

import contextlib

from pyauthkit.codes import CodeAttempt, CodeStore, OneTimeCodeService
from pyauthkit.config import AuthConfig
from pyauthkit.dtos import MessageResponse, ResendRequest, ResetPasswordRequest
from pyauthkit.errors import InvalidResetCodeError
from pyauthkit.passwords import PasswordHasher, PasswordPolicy
from pyauthkit.ports import AuthUser, EmailSender, UserStore
from pyauthkit.services.email_links import EmailLinks

GENERIC_RESET_MESSAGE = "If an account exists for this email, a reset code has been sent."


async def issue_reset_code(
    user: AuthUser,
    *,
    codes: OneTimeCodeService,
    email_sender: EmailSender,
    email_links: EmailLinks,
) -> None:
    """Issue within the atomic per-user limit and keep credentials out of URLs."""
    issued = await codes.issue(user)
    if issued is None:
        return

    with contextlib.suppress(Exception):
        await email_sender.send(
            to=user.email,
            subject="Your password reset code",
            body=(
                f"Your password reset code is {issued.plain}.\n\n"
                f"Enter it on: {email_links.reset_password()}\n\n"
                f"Expires at {issued.expires_at.isoformat()}.\n\n"
                "If you didn't ask for this, you can ignore this email."
            ),
        )


class RequestPasswordResetService:
    """Unified request/resend flow with an identical response for every account state."""

    def __init__(
        self,
        users: UserStore,
        codes: CodeStore,
        email_sender: EmailSender,
        email_links: EmailLinks,
        config: AuthConfig,
    ) -> None:
        self._users = users
        self._codes = OneTimeCodeService(codes, config, "password-reset")
        self._email_sender = email_sender
        self._email_links = email_links

    async def execute(self, payload: ResendRequest) -> MessageResponse:
        email = str(payload.email).lower().strip()
        user = await self._users.find_by_email(email)
        if user is not None and user.is_active and user.is_email_verified:
            await issue_reset_code(
                user, codes=self._codes, email_sender=self._email_sender, email_links=self._email_links
            )
        return MessageResponse(message=GENERIC_RESET_MESSAGE)


# Both public entry points now enforce the same limits and indistinguishable response.
ResendResetCodeService = RequestPasswordResetService


class ConfirmPasswordResetService:
    """Consume a valid code, apply a new password and invalidate existing refresh sessions."""

    def __init__(
        self,
        users: UserStore,
        codes: CodeStore,
        hasher: PasswordHasher,
        policy: PasswordPolicy,
        config: AuthConfig,
    ) -> None:
        self._users = users
        self._codes = OneTimeCodeService(codes, config, "password-reset")
        self._hasher = hasher
        self._policy = policy

    async def execute(self, payload: ResetPasswordRequest) -> MessageResponse:
        self._policy.validate(payload.new_password)
        email = str(payload.email).lower().strip()

        user = await self._users.find_by_email(email)
        if user is None or not user.is_active or not user.is_email_verified:
            raise InvalidResetCodeError
        if await self._codes.consume(user, payload.code) is not CodeAttempt.ACCEPTED:
            raise InvalidResetCodeError

        # Consume before account mutation so even a failed write cannot replay the code.
        user.set_password_hash(await self._hasher.hash(payload.new_password))
        user.bump_token_version()
        await self._users.save(user)
        return MessageResponse(message="Password has been reset successfully.")


__all__ = [
    "GENERIC_RESET_MESSAGE",
    "ConfirmPasswordResetService",
    "RequestPasswordResetService",
    "ResendResetCodeService",
    "issue_reset_code",
]
