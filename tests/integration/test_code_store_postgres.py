"""Real PostgreSQL coverage for concurrent recovery-code transitions.

Run against the disposable database configured as TEST_DATABASE_URL. Each test
uses a newly created schema; existing or unrelated database tables are untouched.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.schema import CreateSchema, DropSchema

from pyauthkit.codes import CodeAttempt, OneTimeCode
from pyauthkit.sqlalchemy.models import Base, PasswordResetCodeModel
from pyauthkit.sqlalchemy.repositories import SqlCodeStore

pytestmark = pytest.mark.integration


@pytest.fixture
async def stores() -> AsyncIterator[tuple[SqlCodeStore, SqlCodeStore]]:
    raw_url = os.environ.get("TEST_DATABASE_URL")
    if not raw_url:
        pytest.skip("TEST_DATABASE_URL is not set (requires a disposable PostgreSQL database)")
    url = make_url(raw_url)
    assert url.drivername == "postgresql+asyncpg" and url.database == "pyauthkit_test"
    schema = f"auth_test_{uuid4().hex}"
    admin = create_async_engine(url)
    async with admin.begin() as connection:
        await connection.execute(CreateSchema(schema))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": schema}})
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        yield SqlCodeStore(sessions, PasswordResetCodeModel), SqlCodeStore(sessions, PasswordResetCodeModel)
    finally:
        await engine.dispose()
        async with admin.begin() as connection:
            await connection.execute(DropSchema(schema, cascade=True))
        await admin.dispose()


def record(*, user_id: str = "account-1", expired: bool = False) -> OneTimeCode:
    code_id = str(uuid4())
    return OneTimeCode(
        code_id,
        user_id,
        f"test-verifier-{code_id}",
        datetime.now(timezone.utc) + timedelta(minutes=-1 if expired else 5),
    )


@pytest.mark.asyncio
async def test_postgres_concurrent_issuance_enforces_shared_cap(stores: tuple[SqlCodeStore, SqlCodeStore]) -> None:
    first, second = stores
    records = [record() for _ in range(10)]
    issued = await asyncio.gather(
        *((first if i % 2 else second).issue(code, window_minutes=15, max_codes=3) for i, code in enumerate(records))
    )
    assert sum(code is not None for code in issued) == 3
    active = await first.find_latest_active("account-1")
    assert active is not None
    for code in records:
        if code.id != active.id:
            assert await second.attempt(code.id, code.code_hash, max_attempts=5) is CodeAttempt.REJECTED
    assert await second.issue(record(), window_minutes=15, max_codes=3) is None
    assert await second.find_latest_active("account-1") == active
    assert await first.attempt(active.id, active.code_hash, max_attempts=5) is CodeAttempt.ACCEPTED


@pytest.mark.asyncio
async def test_postgres_atomic_attempt_and_invalidation(stores: tuple[SqlCodeStore, SqlCodeStore]) -> None:
    first, second = stores
    code = record()
    assert await first.issue(code, window_minutes=15, max_codes=5) is not None
    results = await asyncio.gather(
        *((first if i % 2 else second).attempt(code.id, "wrong-verifier", max_attempts=3) for i in range(8))
    )
    assert results.count(CodeAttempt.REJECTED) == 3
    assert results.count(CodeAttempt.LIMITED) == 5
    active = await second.find_latest_active(code.user_id)
    assert active is not None and active.attempt_count == 3
    assert await second.attempt(code.id, code.code_hash, max_attempts=3) is CodeAttempt.LIMITED

    next_code = record()
    assert await second.issue(next_code, window_minutes=15, max_codes=5) is not None
    results = await asyncio.gather(
        *((first if i % 2 else second).attempt(next_code.id, next_code.code_hash, max_attempts=3) for i in range(8))
    )
    assert results.count(CodeAttempt.ACCEPTED) == 1
    assert results.count(CodeAttempt.REJECTED) == 7
    assert await first.find_latest_active(code.user_id) is None

    third = record()
    assert await first.issue(third, window_minutes=15, max_codes=5) is not None
    await second.invalidate_active(third.user_id)
    assert await first.attempt(third.id, third.code_hash, max_attempts=3) is CodeAttempt.REJECTED

    expired = record(expired=True)
    assert await first.issue(expired, window_minutes=15, max_codes=5) is not None
    assert await second.attempt(expired.id, expired.code_hash, max_attempts=3) is CodeAttempt.REJECTED
