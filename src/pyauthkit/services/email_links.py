"""Credential-free links to host authentication pages."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EmailLinks:
    """Build frontend links without email addresses, codes or credentials in URLs.

    Override for host-specific routes, keeping the same credential-free contract.
    """

    base_url: str

    def verify_email(self) -> str:
        return f"{self._base()}/verify-email"

    def sign_in(self) -> str:
        return f"{self._base()}/login"

    def reset_password(self) -> str:
        return f"{self._base()}/reset-password"

    def _base(self) -> str:
        return self.base_url.rstrip("/")


__all__ = ["EmailLinks"]
