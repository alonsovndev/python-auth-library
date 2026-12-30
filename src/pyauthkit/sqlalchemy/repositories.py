"""SQLAlchemy-backed store adapters.

Each adapter takes an :class:`~sqlalchemy.ext.asyncio.async_sessionmaker` so it can open its
own short transaction per call — safe to share across requests and instances.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, cast

from sqlalchemy import BigInteger, delete, func, literal, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pyauthkit.codes import CodeAttempt, OneTimeCode, evaluate_code_attempt
from pyauthkit.lockout import LockoutState
from pyauthkit.sqlalchemy.models import (
    AccountLockoutModel,
    PasswordResetCodeModel,
    RevokedRefreshTokenModel,
    VerificationCodeModel,
)

CodeModel = VerificationCodeModel | PasswordResetCodeModel
SessionFactory = async_sessionmaker[AsyncSession]


def _to_code(row: CodeModel) -> OneTimeCode:
    return OneTimeCode(
        id=str(row.id),
        user_id=row.user_id,
        code_hash=row.code_hash,
        expires_at=row.expires_at,
        attempt_count=row.attempt_count,
        used_at=row.used_at,
        created_at=row.created_at,
    )


class SqlCodeStore:
    """One-time code store backed by a Postgres table.

    Pass ``model=VerificationCodeModel`` (verification codes) or
    ``model=PasswordResetCodeModel`` (reset codes).
    """

    def __init__(
        self,
        session_factory: SessionFactory,
        model: type[VerificationCodeModel] | type[PasswordResetCodeModel] = VerificationCodeModel,
    ) -> None:
        self._session_factory = session_factory
        self._model = model

    async def _lock_user(self, session: AsyncSession, user_id: str) -> None:
        # There may be no existing rows for a new account. A transaction-scoped
        # PostgreSQL advisory lock serializes issuance/invalidation even then.
        scope = f"{self._model.__tablename__}\0{user_id}".encode()
        key = int.from_bytes(hashlib.sha256(scope).digest()[:8], byteorder="big", signed=True)
        await session.execute(select(func.pg_advisory_xact_lock(literal(key, type_=BigInteger()))))

    async def issue(self, code: OneTimeCode, *, window_minutes: int, max_codes: int) -> OneTimeCode | None:
        async with self._session_factory() as session:
            # The count must observe commits made while waiting for the advisory lock.
            await session.connection(execution_options={"isolation_level": "READ COMMITTED"})
            await self._lock_user(session, code.user_id)
            now = datetime.now(timezone.utc)
            since = now - timedelta(minutes=window_minutes)
            stmt = select(func.count()).where(self._model.user_id == code.user_id, self._model.created_at >= since)
            if int((await session.execute(stmt)).scalar_one()) >= max_codes:
                return None
            await self._invalidate(session, code.user_id, now)
            session.add(
                self._model(
                    id=uuid.UUID(code.id),
                    user_id=code.user_id,
                    code_hash=code.code_hash,
                    expires_at=code.expires_at,
                    attempt_count=0,
                    created_at=now,
                )
            )
            await session.commit()
            return replace(code, attempt_count=0, used_at=None, created_at=now)

    async def find_latest_active(self, user_id: str) -> OneTimeCode | None:
        async with self._session_factory() as session:
            stmt = (
                select(self._model)
                .where(
                    self._model.user_id == user_id,
                    self._model.used_at.is_(None),
                    self._model.expires_at > datetime.now(timezone.utc),
                )
                .order_by(self._model.created_at.desc())
                .limit(1)
            )
            row = (await session.execute(stmt)).scalars().first()
            return _to_code(cast("CodeModel", row)) if row is not None else None

    async def attempt(self, code_id: str, submitted_hash: str, *, max_attempts: int) -> CodeAttempt:
        async with self._session_factory() as session:
            await session.connection(execution_options={"isolation_level": "READ COMMITTED"})
            stmt = select(self._model).where(self._model.id == uuid.UUID(code_id)).with_for_update()
            row = (await session.execute(stmt)).scalars().first()
            if row is None:
                return CodeAttempt.REJECTED
            record = cast("CodeModel", row)
            result, updated = evaluate_code_attempt(
                _to_code(record), submitted_hash, max_attempts, datetime.now(timezone.utc)
            )
            record.attempt_count = updated.attempt_count
            record.used_at = updated.used_at
            await session.commit()
            return result

    async def invalidate_active(self, user_id: str) -> None:
        async with self._session_factory() as session:
            await session.connection(execution_options={"isolation_level": "READ COMMITTED"})
            await self._lock_user(session, user_id)
            await self._invalidate(session, user_id, datetime.now(timezone.utc))
            await session.commit()

    async def _invalidate(self, session: AsyncSession, user_id: str, now: datetime) -> None:
        stmt = (
            update(self._model)
            .where(
                self._model.user_id == user_id,
                self._model.used_at.is_(None),
                self._model.expires_at > now,
            )
            .values(used_at=now)
        )
        await session.execute(stmt)


class SqlLockoutStore:
    """Account lockout store backed by a Postgres table."""

    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    async def get(self, identifier: str) -> LockoutState | None:
        async with self._session_factory() as session:
            row = await session.get(AccountLockoutModel, identifier)
            if row is None:
                return None
            return LockoutState(
                failed_attempts=row.failed_attempts, locked_until=row.locked_until, last_attempt=row.last_attempt
            )

    async def save(self, identifier: str, state: LockoutState) -> None:
        async with self._session_factory() as session:
            await session.merge(
                AccountLockoutModel(
                    identifier=identifier,
                    failed_attempts=state.failed_attempts,
                    locked_until=state.locked_until,
                    last_attempt=state.last_attempt,
                )
            )
            await session.commit()

    async def delete(self, identifier: str) -> None:
        async with self._session_factory() as session:
            await session.execute(delete(AccountLockoutModel).where(AccountLockoutModel.identifier == identifier))
            await session.commit()

    async def list_all(self) -> dict[str, LockoutState]:
        async with self._session_factory() as session:
            rows = (await session.execute(select(AccountLockoutModel))).scalars().all()
            return {
                row.identifier: LockoutState(
                    failed_attempts=row.failed_attempts, locked_until=row.locked_until, last_attempt=row.last_attempt
                )
                for row in rows
            }


class SqlRevocationStore:
    """Revoked-token store backed by a Postgres table."""

    def __init__(self, session_factory: SessionFactory) -> None:
        self._session_factory = session_factory

    async def add(self, token_hash: str, expires_at: datetime) -> bool:
        async with self._session_factory() as session:
            stmt = (
                pg_insert(RevokedRefreshTokenModel)
                .values(token_hash=token_hash, expires_at=expires_at)
                .on_conflict_do_nothing(index_elements=["token_hash"])
            )
            result = await session.execute(stmt)
            await session.commit()
            return bool(cast("CursorResult[Any]", result).rowcount > 0)

    async def contains(self, token_hash: str) -> bool:
        async with self._session_factory() as session:
            row = await session.get(RevokedRefreshTokenModel, token_hash)
            return row is not None

    async def clear_all(self) -> None:
        async with self._session_factory() as session:
            await session.execute(delete(RevokedRefreshTokenModel))
            await session.commit()

    async def count(self) -> int:
        async with self._session_factory() as session:
            return int((await session.execute(select(func.count()).select_from(RevokedRefreshTokenModel))).scalar_one())


__all__ = ["SqlCodeStore", "SqlLockoutStore", "SqlRevocationStore"]
