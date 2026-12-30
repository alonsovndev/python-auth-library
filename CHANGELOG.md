# Changelog

## Unreleased

- Use keyed, purpose/account-bound recovery verifiers instead of password hashing for
  verification and reset codes. Allow a dedicated recovery secret and invalidate old codes.
- Enforce atomic issuance windows, attempt counters and single-use consumption in
  memory and PostgreSQL; add concurrent PostgreSQL integration tests to CI.
- Share registration/resend and reset/resend limits, use generic recovery responses
  and avoid credentials in email links.
- Breaking: custom code stores implement atomic transitions, issuance constructors
  no longer take a password hasher, and email link builders no longer take credentials.

- Use Argon2id for new passwords by default, support legacy bcrypt verification with
  an explicit byte limit, and expose a host-controlled hash upgrade helper.
- Adopt a length-first 15–256-character policy with an injectable local blocklist;
  support existing valid shorter passwords on login.
- Require the email owner to choose a password when verifying their account, and
  avoid exposing submitted credentials in auth validation errors and password DTO representations.
- Perform comparable hash work for unknown/inactive accounts; mixed legacy and current
  hashing algorithms and distributed abuse controls require further review.

- Strengthen JWT purpose, identity and session claim validation; prohibit reserved custom
  claim overrides and restrict the built-in signing algorithms to HMAC variants.
- Keep refresh-token revocation for the validated token lifetime and check the current
  account status when refreshing.
- Redact the signing key from configuration representations and prevent caching successful
  login/refresh responses.
- Document compatibility, residual security risks and handbook-aligned adoption gates.

## 0.1.0 (unreleased)

- `AuthConfig` centralising secret, algorithm, expirations, audience/issuer, lockout thresholds, code TTLs and cookie settings.
- `TokenService`: JWT access/refresh creation and verification with token-type separation, `tv` (forced logout) and per-account extra claims.
- `PasswordHasher`: async bcrypt hashing/verification behind a swappable protocol.
- `AccountLockoutService`: progressive lockout after consecutive failures with a pluggable store (in-memory default).
- `TokenRevocationService`: single-use refresh-token rotation with hashed-at-rest identifiers.
- One-time codes for email verification and password reset (TTL, attempt limits, resend windows).
- Ports: `AuthUser`, `UserStore`, `EmailSender`, `RegistrationBuilder`, `CodeStore`, `LockoutStore`, `RevocationStore`.
- Generic services (login, register, verify email, resend verification, refresh, logout, revoke-all, forgot/resend/confirm reset).
- Optional `[fastapi]` extra: `build_auth_router`, `get_current_user`, `get_request_context`, `require_roles`, browser cookie sessions.
- Optional `[sqlalchemy]` extra: Postgres adapters for codes, lockout and token revocation.
