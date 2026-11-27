import sys
import uuid
import pytest
from pathlib import Path
from typing import AsyncGenerator

# Ensure backend root is always on sys.path regardless of execution directory
backend_dir = Path(__file__).resolve().parent / "backend"
if str(backend_dir) not in sys.path:
    sys.path.insert(0, str(backend_dir))

from app.main import app
from app.core.database import init_db, AsyncSessionLocal
from app.models.user import User, UserRole
from app.core.security import PasswordSecurity
from app.core.jwt import JWTService
from app.core.auth import get_current_user, get_current_active_user
from sqlalchemy.future import select

import httpx
from httpx import AsyncClient, ASGITransport

from app.core.rate_limiter import rate_limiter

# Seeded test user credentials
TEST_ADMIN_ID = "00000000-0000-0000-0000-000000000001"
TEST_ADMIN_USER = "test_admin"

@pytest.fixture(autouse=True)
def reset_rate_limiter_for_test():
    """Reset rate limiter state before each test so isolated tests don't exhaust limits."""
    rate_limiter.requests.clear()
    yield
    rate_limiter.requests.clear()

# Monkeypatch httpx.AsyncClient.__init__ during pytest execution to default X-Test-User-Id header if none specified
_orig_async_client_init = httpx.AsyncClient.__init__

def _patched_async_client_init(self, *args, **kwargs):
    headers = kwargs.get("headers") or {}
    if isinstance(headers, dict) and "Authorization" not in headers and "X-Test-User-Id" not in headers:
        headers["X-Test-User-Id"] = TEST_ADMIN_ID
    kwargs["headers"] = headers
    _orig_async_client_init(self, *args, **kwargs)

httpx.AsyncClient.__init__ = _patched_async_client_init

@pytest.fixture(autouse=True)
async def ensure_db_initialized():
    """Ensure database schema and standard test accounts exist before test runs."""
    await init_db()
    async with AsyncSessionLocal() as session:
        # Check if test admin exists
        stmt = select(User).filter(User.id == TEST_ADMIN_ID)
        res = await session.execute(stmt)
        admin = res.scalars().first()
        if not admin:
            admin = User(
                id=TEST_ADMIN_ID,
                username=TEST_ADMIN_USER,
                email="test_admin@forensiq.org",
                hashed_password=PasswordSecurity.hash_password("AdminPass123!"),
                role=UserRole.ADMIN,
                is_active=True
            )
            session.add(admin)
            await session.commit()
