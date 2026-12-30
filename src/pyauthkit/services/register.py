"""Public self-registration pending email verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from pyauthkit.codes import CodeStore, OneTimeCodeService
from pyauthkit.config import AuthConfig
from pyauthkit.dtos import RegisterRequest, RegisterResponse
from pyauthkit.passwords import PasswordPolicy
from pyauthkit.ports import EmailSender, RegistrationBuilder, RegistrationData, UserStore
from pyauthkit.services._helpers import iso_z, mask_email
from pyauthkit.services.email_links import EmailLinks
from pyauthkit.services.verification import issue_verification_code


class RegisterService:
    """Creates an unverified account and emails it a code.

    No tokens are issued: the account signs in only after ``VerifyEmailService`` succeeds.
    Return a generic response for new, existing, ineligible and rate-limited accounts.
    Existing unverified accounts use the same code issuance limit as the resend path.
    """

    def __init__(
        self,
        users: UserStore,
        codes: CodeStore,
        email_sender: EmailSender,
        email_links: EmailLinks,
        policy: PasswordPolicy,
        builder: RegistrationBuilder,
        config: AuthConfig,
    ) -> None:
        self._users = users
        self._codes = OneTimeCodeService(codes, config, "email-verification")
        self._email_sender = email_sender
        self._email_links = email_links
        self._policy = policy
        self._builder = builder
        self._config = config

    async def execute(self, payload: RegisterRequest) -> RegisterResponse:
        self._policy.validate(payload.password)
        email = str(payload.email).lower().strip()

        user = await self._users.find_by_email(email)
        if user is None:
            data = RegistrationData(
                email=email,
                password=payload.password,
                display_name=payload.display_name.strip(),
                attributes=payload.attributes,
            )
            user = await self._builder.create_user(data, replacing=None)

        if user is None or not user.is_active or user.is_email_verified or user.email != email:
            return self._generic_response(email)

        expires_at = await issue_verification_code(
            user,
            codes=self._codes,
            email_sender=self._email_sender,
            email_links=self._email_links,
        )
        if expires_at is None:
            return self._generic_response(email)
        return RegisterResponse(email=mask_email(email), code_expires_at=iso_z(expires_at))

    def _generic_response(self, email: str) -> RegisterResponse:
        decoy_expires_at = datetime.now(timezone.utc) + timedelta(minutes=self._config.verification_code_ttl_minutes)
        return RegisterResponse(email=mask_email(email), code_expires_at=iso_z(decoy_expires_at))


__all__ = ["RegisterService"]
