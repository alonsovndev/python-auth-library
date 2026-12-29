# pyauthkit

A framework-agnostic authentication toolkit for Python backends: JWT access/refresh
rotation, Argon2id password hashing with legacy bcrypt verification, progressive account lockout, one-time codes backed by
hashes, and optional FastAPI + SQLAlchemy integrations.

It is a library, not a service: your application owns its user model and persistence; the
toolkit supplies the security machinery around them through small port interfaces.

> **Alpha / evaluation only.** This package is not yet approved for production use. See
> [engineering and security readiness](docs/readiness.md) for the verification and adoption gates.

## Features

- **Token service** — short-lived access + single-use refresh tokens with audience/issuer
  validation, per-type rejection (an access token can never be used as a refresh token and
  vice versa), `tv` (token-version) claim for force-logout, and extra claims per account.
- **Password hashing** — Argon2id via argon2-cffi by default, legacy bcrypt verification,
  bounded asynchronous hashing and a configurable length-first `PasswordPolicy`.
- **Progressive lockout** — configurable failure threshold with escalating durations
  (15 / 30 / 60 / 120 min) behind a pluggable store.
- **Revocation** — refresh-token rotation with hash-at-rest replay protection.
- **One-time codes** — email-verification and password-reset codes with TTLs, wrong-attempt
  caps, and resend rate limiting; only hashes are stored.
- **Account-enumeration protection** — login, registration and reset endpoints answer with
  generic messages for every edge case so they cannot be used to probe for accounts.
- **FastAPI extra** — `install()`, `build_auth_router()` (9 endpoints), `get_current_user`,
  `get_request_context`, `require_roles`, and browser cookie sessions with origin checks.
- **SQLAlchemy extra** — Postgres adapters for codes, lockout state and revocation.

## Install

```bash
# From a reviewed checkout of this repository, for development/evaluation:
python -m pip install .                 # core only (in-memory defaults)
python -m pip install ".[fastapi]"       # + FastAPI routes/guards
python -m pip install ".[sqlalchemy]"    # + Postgres store adapters
```

Requires Python ≥ 3.10; Python 3.12 is the handbook baseline for development.
GitHub Release wheels are planned. Do not install the bare package name from PyPI
until official publication has been separately approved.

## Quick start (FastAPI)

```python
import os

from fastapi import FastAPI
from pyauthkit import Argon2idPasswordHasher, AuthConfig, AuthContainer
from pyauthkit.fastapi import build_auth_router, install

# 1. Implement the ports on your own model/repository/email sender.
#    AuthUser, UserStore, RegistrationBuilder, EmailSender — see "Ports" below.
from myapp.auth import MyUserStore, MyRegistrationBuilder, MyEmailSender

config = AuthConfig(
    secret_key=os.environ["AUTH_SECRET_KEY"],  # random key; ≥ 32 bytes for HS256
    audience="myapp",
    issuer="myapp",
)
hasher = Argon2idPasswordHasher()
container = AuthContainer(
    config,
    users=MyUserStore(),
    email_sender=MyEmailSender(),
    registration_builder=MyRegistrationBuilder(hasher),
    password_hasher=hasher,
)

app = FastAPI()
install(app, container)  # sets app.state.auth + error handlers
app.include_router(build_auth_router(container))
```

The router exposes:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/auth/register` | start an account, emails a verification code |
| POST | `/auth/verify-email` | confirm the code and set the owner-chosen password |
| POST | `/auth/resend-verification` | reissue the verification code |
| POST | `/auth/login` | credentials → access/refresh pair |
| POST | `/auth/refresh` | rotate the single-use refresh token |
| POST | `/auth/logout` | revoke the refresh token |
| POST | `/auth/forgot-password` | email a reset code |
| POST | `/auth/resend-reset-code` | reissue the reset code |
| POST | `/auth/reset-password` | apply a new password + end sessions |

Protect your own routes:

```python
from typing import Annotated
from fastapi import Depends
from pyauthkit.fastapi import get_request_context, require_roles


@router.get("/projects")
async def list_projects(ctx: Annotated[..., Depends(get_request_context)]):
    return {"user_id": ctx.user_id, "role": ctx.role}


admin_only = require_roles("admin")
```

### Browser (cookie) sessions

Frontends that cannot read a refresh token send `X-Session-Mode: cookie` plus a trusted
`Origin` on login/refresh/logout; the refresh token then lives in an HttpOnly cookie and is
never returned in the body. Cookies are only issued after the origin passes the configured
allow-list.

```python
AuthConfig(
    ...,
    trusted_origins=("https://app.example.com",),
    allow_localhost_origins=True,  # http://localhost:PORT during development
    cookie_secure=True,  # set False only over plain HTTP
)
```

## Core usage without FastAPI

The services are plain classes wired from an `AuthContainer`; use them from any framework:

```python
from pyauthkit import AuthContainer, LoginRequest

container = AuthContainer(config, users=..., email_sender=..., registration_builder=...)
from pyauthkit.services.login import LoginService

tokens = await LoginService(
    container.users, container.token_service, container.password_hasher, container.lockout_service
).execute(LoginRequest(email="a@b.com", password="example long passphrase"))
```

## Ports (implement these)

| Port | Responsibility |
| --- | --- |
| `AuthUser` | Minimal mutable view of your user entity (id, email, password hash, role, active/verified flags, token version, extra claims). |
| `UserStore` | `find_by_email`, `find_by_id`, `save`. |
| `RegistrationBuilder` | Provisions a new unverified account (hash the password, add your defaults); returns `None` to signal an email race. |
| `EmailSender` | Delivers the verification/reset emails. |

Built-in in-memory implementations exist for code stores, lockout and revocation; swap in
the Postgres adapters (`pyauthkit.sqlalchemy`) or Redis for multi-instance deployments.

## Password policy and legacy migration

New credentials use Argon2id through the maintained [argon2-cffi](https://argon2-cffi.readthedocs.io/en/stable/)
library. The default policy requires 15–256 characters, accepts passphrases and Unicode,
and does not require particular character classes. A small built-in common-password list
is only a baseline: configure a maintained local compromised-password list and
context-aware checks for production. Do not send plaintext passwords to an external service.

The registration builder must use the same hasher as the auth container. Email verification
now requires a password selected by the verified owner; clients must send `password` with
the verification code, even for self-registration. Password lengths are checked by the
service before hashing rather than trusting only frontend controls.

Legacy bcrypt hashes remain valid for inputs up to 72 UTF-8 bytes. Old passwords outside
that limit require recovery rather than silently truncating. Existing shorter valid
passwords can still sign in; the strengthened policy applies when setting new credentials.

Hosts can migrate verified legacy credentials using the built-in helper:

```python
verified, replacement = await hasher.verify_and_upgrade(plain_password, stored_hash)
```

The helper returns a replacement only for a successfully verified bcrypt hash. Persist
it with an atomic compare-and-set against the original hash and current account/session
state; do not save a previously fetched account wholesale. The toolkit does not
automatically rewrite host credentials because its generic user-store port cannot
guarantee that operation is atomic. For users who do not log in, use a reviewed
password-reset path. Existing Argon2id hashes are not automatically downgraded or rewritten.

The default hasher bounds memory-heavy concurrent operations per instance, not global
request concurrency. Benchmark work factors and add shared admission and abuse limits
for the deployment. If using an explicitly injected bcrypt-only implementation as
a transitional measure, note its 72-byte limit and the need to migrate to Argon2id.

See [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) for the design background.
These defaults are not a claim of standards certification.

## Configuration

`AuthConfig` is a frozen dataclass — read `src/pyauthkit/config.py` for the full list.
Key knobs: access/refresh lifetimes, `remember_me` lifetime, lockout thresholds, code TTLs
and attempt caps, resend windows, and cookie settings. JWT issuance supports HS256, HS384
or HS512 with a single explicitly configured signing algorithm. Use a random signing secret of at least 32, 48 or 64 bytes respectively;
`validate_secret=False` is for isolated tests only. Set a unique issuer, audience and key
for every trust boundary. Secret values are excluded from the config representation
(but never log configuration objects or serialise them wholesale).

Additional claims must not overlap reserved system claims. Tokens with missing, malformed
or unexpected purpose/session claims are rejected. Consumers who previously supplied reserved
claims, alternative algorithms or externally constructed tokens must review compatibility.

Access tokens are stateless: logout, password reset, account deactivation and role changes
do not immediately invalidate existing access tokens. They may remain usable until expiry
unless the host performs a current account/version check. The refresh flow checks current
account status and token version, and revocation records cover the verified token's lifetime.
Resource ownership and tenant membership checks remain the consuming application's responsibility.

## Development

```bash
pip install -e ".[all,test]" ruff mypy
ruff check .
ruff format --check .
mypy src
pytest --cov=pyauthkit --cov-report=term-missing --cov-report=xml --cov-fail-under=80
```

## License

MIT — see [LICENSE](LICENSE).