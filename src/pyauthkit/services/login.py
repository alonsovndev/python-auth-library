"""Login: authenticate a password and issue tokens, with lockout protection."""

from __future__ import annotations

from pyauthkit.config import MAX_PASSWORD_LENGTH
from pyauthkit.dtos import LoginRequest, TokenPair
from pyauthkit.errors import AccountLockedError, EmailNotVerifiedError, InvalidCredentialsError
from pyauthkit.lockout import AccountLockoutService
from pyauthkit.passwords import PasswordHasher
from pyauthkit.ports import UserStore
from pyauthkit.services._helpers import issue_token_pair
from pyauthkit.tokens import TokenService


class LoginService:
    """Validates credentials and returns an access/refresh pair.

    Failure ordering is deliberate: the account is locked check first, then credentials
    (performing comparable hash work for unknown/inactive accounts and recording failures),
    and the "email not verified" state only after the password matches. This reduces timing
    differences but does not promise identical timings across legacy hash algorithms.
    """

    def __init__(
        self,
        users: UserStore,
        tokens: TokenService,
        hasher: PasswordHasher,
        lockout: AccountLockoutService,
    ) -> None:
        self._users = users
        self._tokens = tokens
        self._hasher = hasher
        self._lockout = lockout

    async def execute(self, payload: LoginRequest) -> TokenPair:
        email = str(payload.email).lower().strip()

        if await self._lockout.is_locked_out(email):
            info = await self._lockout.get_lockout_info(email) or {}
            raise AccountLockedError(
                message="Account temporarily locked. Try again later.",
                remaining_seconds=int(info.get("remaining_seconds", 0)),
                failed_attempts=int(info.get("failed_attempts", 0)),
            )

        if not payload.password or len(payload.password) > MAX_PASSWORD_LENGTH:
            await self._lockout.record_failed_attempt(email)
            raise InvalidCredentialsError

        user = await self._users.find_by_email(email)
        if user is None or not user.is_active:
            # Spend comparable work on the default hasher rather than returning immediately.
            await self._hasher.hash("dummy-login-work-not-a-credential")
            await self._lockout.record_failed_attempt(email)
            raise InvalidCredentialsError

        if not await self._hasher.verify(payload.password, user.password_hash):
            await self._lockout.record_failed_attempt(email)
            raise InvalidCredentialsError

        if not user.is_email_verified:
            raise EmailNotVerifiedError

        await self._lockout.record_successful_login(email)
        return issue_token_pair(self._tokens, user, remember_me=payload.remember_me)


__all__ = ["LoginService"]
