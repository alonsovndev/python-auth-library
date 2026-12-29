"""End-to-end service flows: register, verify, login, refresh, logout, reset."""

from __future__ import annotations

from dataclasses import dataclass

import jwt
import pytest

from pyauthkit import (
    AuthContainer,
    LoginRequest,
    RegisterRequest,
    ResendRequest,
    ResetPasswordRequest,
    VerifyEmailRequest,
)
from pyauthkit.errors import EmailNotVerifiedError, InvalidCredentialsError
from pyauthkit.services.login import LoginService
from pyauthkit.services.logout import LogoutService
from pyauthkit.services.password_reset import (
    ConfirmPasswordResetService,
    RequestPasswordResetService,
    ResendResetCodeService,
)
from pyauthkit.services.refresh import RefreshTokenService
from pyauthkit.services.register import RegisterService
from pyauthkit.services.verification import ResendVerificationService, VerifyEmailService

PASSWORD = "test passphrase one"


@dataclass
class Flows:
    register: RegisterService
    verify: VerifyEmailService
    resend: ResendVerificationService
    login: LoginService
    refresh: RefreshTokenService
    logout: LogoutService
    request_reset: RequestPasswordResetService
    resend_reset: ResendResetCodeService
    confirm_reset: ConfirmPasswordResetService


def build_flows(container: AuthContainer) -> Flows:
    return Flows(
        register=RegisterService(
            container.users,
            container.verification_codes,
            container.email_sender,
            container.email_links,
            container.password_hasher,
            container.password_policy,
            container.registration_builder,
            container.config,
        ),
        verify=VerifyEmailService(
            container.users,
            container.verification_codes,
            container.password_hasher,
            container.password_policy,
            container.config,
            container.on_email_verified,
        ),
        resend=ResendVerificationService(
            container.users,
            container.verification_codes,
            container.email_sender,
            container.email_links,
            container.password_hasher,
            container.config,
        ),
        login=LoginService(
            container.users, container.token_service, container.password_hasher, container.lockout_service
        ),
        refresh=RefreshTokenService(container.users, container.token_service, container.revocation_service),
        logout=LogoutService(container.token_service, container.revocation_service),
        request_reset=RequestPasswordResetService(
            container.users,
            container.reset_codes,
            container.email_sender,
            container.email_links,
            container.password_hasher,
            container.config,
        ),
        resend_reset=ResendResetCodeService(
            container.users,
            container.reset_codes,
            container.email_sender,
            container.email_links,
            container.password_hasher,
            container.config,
        ),
        confirm_reset=ConfirmPasswordResetService(
            container.users,
            container.reset_codes,
            container.password_hasher,
            container.password_policy,
            container.config,
        ),
    )


@pytest.fixture
def flows(container: AuthContainer) -> Flows:
    return build_flows(container)


async def register_and_verify(container: AuthContainer, flows: Flows, email: str = "user@example.com") -> None:
    await flows.register.execute(RegisterRequest(email=email, password=PASSWORD, display_name="User"))
    await flows.verify.execute(
        VerifyEmailRequest(email=email, code=container.email_sender.last_code(), password=PASSWORD)
    )


@pytest.mark.asyncio
async def test_register_then_verify_then_login(container: AuthContainer, flows: Flows) -> None:
    register = await flows.register.execute(
        RegisterRequest(email="user@example.com", password=PASSWORD, display_name="User")
    )
    assert register.verification_required is True
    assert "*" in register.email  # masked

    await flows.verify.execute(
        VerifyEmailRequest(email="user@example.com", code=container.email_sender.last_code(), password=PASSWORD)
    )

    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    assert tokens.access_token and tokens.refresh_token
    assert tokens.user is not None and tokens.user.email == "user@example.com"


@pytest.mark.asyncio
async def test_login_before_verification_is_rejected(container: AuthContainer, flows: Flows) -> None:
    await flows.register.execute(RegisterRequest(email="user@example.com", password=PASSWORD, display_name="User"))
    with pytest.raises(EmailNotVerifiedError):
        await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))


@pytest.mark.asyncio
async def test_wrong_password_is_rejected(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)
    with pytest.raises(InvalidCredentialsError):
        await flows.login.execute(LoginRequest(email="user@example.com", password="wrong9999"))


@pytest.mark.asyncio
async def test_refresh_rotates_and_rejects_replay(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))

    rotated = await flows.refresh.execute(tokens.refresh_token)
    assert rotated.refresh_token != tokens.refresh_token

    with pytest.raises(jwt.InvalidTokenError):
        await flows.refresh.execute(tokens.refresh_token)


@pytest.mark.asyncio
async def test_logout_revokes_refresh_token(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))

    await flows.logout.execute(tokens.refresh_token)
    with pytest.raises(jwt.InvalidTokenError):
        await flows.refresh.execute(tokens.refresh_token)


@pytest.mark.asyncio
async def test_password_reset_flow(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)

    await flows.request_reset.execute(ResendRequest(email="user@example.com"))
    code = container.email_sender.last_code()

    await flows.confirm_reset.execute(
        ResetPasswordRequest(email="user@example.com", code=code, new_password="replacement passphrase two")
    )

    with pytest.raises(InvalidCredentialsError):
        await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password="replacement passphrase two"))
    assert tokens.access_token


@pytest.mark.asyncio
async def test_register_with_verified_email_is_generic(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)
    response = await flows.register.execute(
        RegisterRequest(email="user@example.com", password=PASSWORD, display_name="User")
    )
    assert response.verification_required is True
    # Owner is notified instead; the response is a masked, account-agnostic shape.
    assert "user@example.com" not in response.email


@pytest.mark.asyncio
async def test_refresh_rejects_unverified_account(container: AuthContainer, flows: Flows) -> None:
    await register_and_verify(container, flows)
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    user = await container.users.find_by_email("user@example.com")
    assert user is not None
    user.is_email_verified = False

    from pyauthkit.errors import UnauthorizedError

    with pytest.raises(UnauthorizedError):
        await flows.refresh.execute(tokens.refresh_token)


@pytest.mark.asyncio
async def test_refresh_and_logout_preserve_original_token_expiry(container: AuthContainer) -> None:
    from dataclasses import replace
    from datetime import datetime

    from pyauthkit import InMemoryRevocationStore, TokenRevocationService, TokenService

    class RecordingStore(InMemoryRevocationStore):
        expires_at: datetime | None = None

        async def add(self, token_hash: str, expires_at: datetime) -> bool:
            self.expires_at = expires_at
            return await super().add(token_hash, expires_at)

    tokens = TokenService(replace(container.config, remember_me_expiration_minutes=43200))
    store = RecordingStore()
    revocation = TokenRevocationService(store)
    container.token_service = tokens
    container.revocation_service = revocation
    flows = build_flows(container)
    await register_and_verify(container, flows)
    pair = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD, remember_me=True))

    rotated = await flows.refresh.execute(pair.refresh_token)
    assert store.expires_at == tokens.get_token_expiry(pair.refresh_token)
    await flows.logout.execute(rotated.refresh_token)
    assert store.expires_at == tokens.get_token_expiry(rotated.refresh_token)


@pytest.mark.asyncio
async def test_refresh_concurrent_requests_only_one_succeeds(container: AuthContainer, flows: Flows) -> None:
    import asyncio

    from pyauthkit.dtos import TokenPair

    await register_and_verify(container, flows)
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    results = await asyncio.gather(
        flows.refresh.execute(tokens.refresh_token),
        flows.refresh.execute(tokens.refresh_token),
        return_exceptions=True,
    )
    assert sum(isinstance(result, TokenPair) for result in results) == 1
    assert sum(isinstance(result, jwt.InvalidTokenError) for result in results) == 1


@pytest.mark.asyncio
async def test_refresh_rejects_revoked_session_version(container: AuthContainer, flows: Flows) -> None:
    from pyauthkit.services.revoke_all import RevokeAllSessionsService

    await register_and_verify(container, flows)
    tokens = await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    assert tokens.user is not None
    await RevokeAllSessionsService(container.users).execute(tokens.user.id)
    with pytest.raises(jwt.InvalidTokenError):
        await flows.refresh.execute(tokens.refresh_token)


@pytest.mark.asyncio
async def test_logout_with_invalid_token_is_idempotent(flows: Flows) -> None:
    assert (await flows.logout.execute("not-a-token")).message == "Logged out successfully."


@pytest.mark.asyncio
async def test_verified_owner_password_replaces_unverified_credentials(container: AuthContainer, flows: Flows) -> None:
    await flows.register.execute(RegisterRequest(email="user@example.com", password=PASSWORD, display_name="User"))
    owner_password = "owner selected passphrase"
    await flows.verify.execute(
        VerifyEmailRequest(email="user@example.com", code=container.email_sender.last_code(), password=owner_password)
    )
    with pytest.raises(InvalidCredentialsError):
        await flows.login.execute(LoginRequest(email="user@example.com", password=PASSWORD))
    assert (await flows.login.execute(LoginRequest(email="user@example.com", password=owner_password))).access_token


@pytest.mark.asyncio
async def test_default_hasher_and_legacy_login(container: AuthContainer, flows: Flows) -> None:
    from pyauthkit import Argon2idPasswordHasher, BcryptPasswordHasher

    defaults = AuthContainer(container.config, container.users, container.email_sender, container.registration_builder)
    assert isinstance(defaults.password_hasher, Argon2idPasswordHasher)
    await register_and_verify(container, flows)
    user = await container.users.find_by_email("user@example.com")
    assert user is not None
    assert user.password_hash.startswith("$argon2id$")

    # Existing legacy credentials still authenticate; the host owns atomic migration.
    user.set_password_hash(await BcryptPasswordHasher().hash("legacy123"))
    await container.users.save(user)
    assert (await flows.login.execute(LoginRequest(email="user@example.com", password="legacy123"))).access_token
    assert user.password_hash.startswith("$2")


@pytest.mark.asyncio
async def test_unknown_account_runs_dummy_hash_and_records_failure(container: AuthContainer, flows: Flows) -> None:
    from unittest.mock import AsyncMock

    hasher = container.password_hasher
    hash_spy = AsyncMock(wraps=hasher.hash)
    hasher.hash = hash_spy
    with pytest.raises(InvalidCredentialsError):
        await flows.login.execute(LoginRequest(email="unknown@example.com", password=PASSWORD))
    hash_spy.assert_awaited_once()
    assert await container.lockout_service.get_failed_attempts("unknown@example.com") == 1


@pytest.mark.asyncio
async def test_overlong_login_does_not_hash(container: AuthContainer, flows: Flows) -> None:
    from unittest.mock import AsyncMock

    from pyauthkit.config import MAX_PASSWORD_LENGTH

    hash_spy = AsyncMock()
    container.password_hasher.hash = hash_spy
    with pytest.raises(InvalidCredentialsError):
        await flows.login.execute(LoginRequest(email="unknown@example.com", password="a" * (MAX_PASSWORD_LENGTH + 1)))
    hash_spy.assert_not_awaited()
