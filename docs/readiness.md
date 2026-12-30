# Engineering and security readiness

Status: alpha; local evaluation only. The library is a reference implementation, not a
security certification or a standalone identity provider. It is not yet production-ready.

## Standards

The [engineering handbook](https://github.com/alonsovndev/engineering-handbook) defines
the review criteria. In particular:

- [Authentication and authorization](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/security/authentication-authorization.md)
  and [ADR-011](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/adr/adr-011-security-baseline.md).
- [Clean Architecture](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/architecture/clean-architecture.md)
  and [design principles](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/architecture/design-principles.md).
- [Security review](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/security/security-review.md),
  [backend testing](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/testing/backend-testing.md)
  and the [coverage gate](https://github.com/alonsovndev/engineering-handbook/blob/main/docs/testing/coverage-gate.md).

Keep domain identity, credentials, persistence, and authorization responsibilities explicit.
Retain the existing small ports and optional framework/database adapters rather than applying
a service template's directory structure mechanically to a single-purpose library.
Do not add an identity provider, database, external protocol or speculative abstraction
without a demonstrated requirement. Use maintained cryptographic libraries.

## Responsibility boundary

| Library | Consuming application |
| --- | --- |
| Credential helpers and reviewed token/session workflows | Account identities, lifecycle, database and migrations |
| Framework-agnostic services and optional HTTP/persistence adapters | Authorization policy, tenant isolation and ownership checks |
| Security configuration and explicit token validation | Secret management, TLS, origin configuration and deployment security |
| Auth-specific tests and store contracts | Integration tests, shared abuse limits, audit events and incident response |

In-memory security stores are for isolated development/testing. Production adoption requires
shared durable state, actual database integration tests and a reviewed security configuration.
Host endpoints must explicitly deny unauthorized access; a role or a verified claim alone
does not establish ownership or tenant membership.

## Adoption gates

These are planned checks, not a claim of compliance. Complete and record evidence before
issuing an approved release or using the library for production identities.

| Concern | Current scope / required follow-up |
| --- | --- |
| JWT purpose and validation | Strict HMAC algorithm, issuer, audience, identity, lifetime and session claims; cover negative cases in tests. Assess key rotation and access-token revocation needs. |
| Session lifecycle | Review duration, user status, token version, atomic rotation and replay handling. Add durable session-family revocation, concurrent refresh tests and explicit access-token validity semantics. |
| Passwords | Argon2id default, bcrypt verification and a host-controlled conditional migration helper, length bounds and a configurable local blocklist implemented. Benchmark workload, validate the host compare-and-set operation and compromised-password coverage before adoption. |
| Recovery and verification | Owner-chosen password, purpose/account-bound HMAC verifiers, atomic code consumption and per-account issuance/attempt limits implemented. PostgreSQL concurrency tests are configured for CI. Review host conditional account writes, retention, queued delivery/timing and shared request admission controls before adoption. |
| Browser and mobile | Validate cookie/CSRF handling, exact origins, HTTPS and secure mobile storage with consuming applications. |
| Authorization | Verify role guards and deny-by-default routes; exercise host resource and tenant checks before adoption. |
| Architecture | Enforce inward imports, isolate composition from adapters, avoid domain dependencies on HTTP or ORM frameworks. |
| Tests | CI enforces at least 80% overall line coverage; target 90% for auth/security paths, include real PostgreSQL integration and adversarial/concurrent workflow tests; dedicated database service covers code-store races in CI. |
| Packaging | Review dependency and artifact integrity; validate versioned wheels before public distribution. Switch to explicit GitHub Release distribution before creating release tags; no PyPI publication until separately approved. |
| Security review | Record threat model, residual risks, private vulnerability reporting contact, and completed checks. Independent review is required before high-risk adoption. |

Application requirements vary: use a maintained identity provider for federated sign-in,
MFA or enterprise SSO unless a specific reviewed integration is needed. Do not implement
OAuth/OIDC protocols or cryptographic primitives from scratch.

## Session semantics

Refresh tokens are single-use and the verified token expiry is the revocation retention
boundary. Replaying a used token is rejected, but this does not yet implement family-wide
revocation. A stateless access token remains valid until expiry after logout, password reset,
disablement or role change. Applications with stricter requirements must check current
account/session state. No long-lived access token should be treated as revocable merely
because its refresh token has been revoked.

The initial hardening changes intentionally reject invalid historical or custom claims and
unsupported signing algorithms. Review consumers and invalidate affected sessions during
migration rather than weakening validation. Custom revocation service implementations must
support the validated expiration keyword.

Avoid public reports with exploit details or sensitive data. Establish and verify a private
reporting channel before the first public release.
