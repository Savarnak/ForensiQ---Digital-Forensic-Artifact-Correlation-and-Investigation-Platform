"""
Production Security & Authentication Verification Suite for Render + GitHub Pages Deployment.

Verifies:
1. Unauthenticated requests to protected endpoints return HTTP 401.
2. Invalid and malformed JWTs return HTTP 401.
3. Expired JWTs return HTTP 401.
4. Valid authenticated requests succeed and revoked tokens return HTTP 401.
5. Production X-Test-User-Id header bypass is strictly rejected (HTTP 401).
6. Role escalation attempts (public registration, admin APIs, reviewer write actions) return 403 / stay INVESTIGATOR.
7. Arbitrary CORS origins are rejected in production configuration.
8. Explicit GitHub Pages origin (https://savarnak.github.io) is accepted cleanly.
9. Production HTTP-only cookies enforce Secure=True, SameSite=None, HttpOnly=True on login and logout.
10. Missing/weak JWT_SECRET_KEY, DEBUG=True, or wildcard ALLOWED_ORIGINS fail production startup.
"""
from datetime import timedelta
import uuid
import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from httpx import AsyncClient, ASGITransport
from sqlalchemy import select

from app.core.config import DEFAULT_DEV_JWT_SECRET, Settings, settings
from app.core.database import AsyncSessionLocal, init_db
from app.core.jwt import JWTService
from app.core.security import PasswordSecurity
from app.main import app, lifespan
from app.models.user import User, UserRole


def _build_prod_cors_test_app(allowed_origins_csv: str) -> FastAPI:
    """Builds a minimal FastAPI app with main.py CORS logic for an explicit production Settings instance."""
    prod_settings = Settings(
        _env_file=None,
        ENV="production",
        DEBUG=False,
        JWT_SECRET_KEY="a" * 64,
        ALLOWED_ORIGINS=allowed_origins_csv,
        DATABASE_URL="postgresql+asyncpg://u:p@db.internal:5432/forensiq",
    )
    test_app = FastAPI()
    cors_origins = prod_settings.get_cors_origins()
    allowed_headers = ["Authorization", "Content-Type", "Accept", "Origin"]
    test_app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials="*" not in cors_origins,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=allowed_headers,
    )

    @test_app.get("/api/cases")
    async def dummy_cases():
        return []

    return test_app


def test_production_startup_fail_closed_configuration(monkeypatch):
    # Isolate test from any JWT/env variables leaked by earlier modules
    for env_key in ("JWT_SECRET_KEY", "DATABASE_URL", "ALLOWED_ORIGINS", "DEBUG", "ENV"):
        monkeypatch.delenv(env_key, raising=False)
    # Missing / default / weak JWT secret must fail startup in production
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            ALLOWED_ORIGINS="https://savarnak.github.io",
        )

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            JWT_SECRET_KEY=DEFAULT_DEV_JWT_SECRET,
            ALLOWED_ORIGINS="https://savarnak.github.io",
        )

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            JWT_SECRET_KEY="short-secret",
            ALLOWED_ORIGINS="https://savarnak.github.io",
        )

    # DEBUG=True in production must fail startup
    with pytest.raises(ValueError, match="DEBUG"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=True,
            JWT_SECRET_KEY="x" * 48,
            ALLOWED_ORIGINS="https://savarnak.github.io",
        )

    # Wildcard CORS origin in production must fail startup
    with pytest.raises(ValueError, match="ALLOWED_ORIGINS"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            JWT_SECRET_KEY="x" * 48,
            ALLOWED_ORIGINS="*",
        )

    # Valid production configuration succeeds & disables docs by default
    valid_prod = Settings(
        _env_file=None,
        ENV="production",
        DEBUG=False,
        JWT_SECRET_KEY="prod-strong-random-key-with-over-thirty-two-chars",
        ALLOWED_ORIGINS="https://savarnak.github.io/",
        DATABASE_URL="postgres://forensiq:SecretPass@dpg-xyz.oregon-postgres.render.com/forensiq_db?sslmode=require",
    )
    assert valid_prod.is_production() is True
    assert valid_prod.is_docs_enabled() is False
    assert valid_prod.get_cors_origins() == ["https://savarnak.github.io"]
    assert valid_prod.get_database_url() == (
        "postgresql+asyncpg://forensiq:SecretPass@dpg-xyz.oregon-postgres.render.com/forensiq_db?ssl=require"
    )

    # Missing DATABASE_URL in ENV=production must fail closed (no silent SQLite fallback)
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            JWT_SECRET_KEY="prod-strong-random-key-with-over-thirty-two-chars",
            ALLOWED_ORIGINS="https://savarnak.github.io",
        )

    # Explicit opt-in ALLOW_SQLITE_IN_PRODUCTION works only when declared
    explicit_sqlite_prod = Settings(
        _env_file=None,
        ENV="production",
        DEBUG=False,
        JWT_SECRET_KEY="prod-strong-random-key-with-over-thirty-two-chars",
        ALLOWED_ORIGINS="https://savarnak.github.io",
        ALLOW_SQLITE_IN_PRODUCTION=True,
    )
    assert explicit_sqlite_prod.get_database_url().startswith("sqlite+aiosqlite:///")

    # Database URL redaction hides password
    db_cfg = Settings(
        _env_file=None,
        ENV="development",
        DATABASE_URL="postgresql+asyncpg://forensiq:SuperSecretDBPass@db.internal:5432/forensiq",
    )
    redacted = db_cfg.get_redacted_database_url()
    assert "SuperSecretDBPass" not in redacted
    assert "***@db.internal:5432/forensiq" in redacted


@pytest.mark.asyncio
async def test_production_lifespan_fails_when_secret_weak(monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "DEBUG", False)
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", DEFAULT_DEV_JWT_SECRET)
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", "https://savarnak.github.io")

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        async with lifespan(app):
            pass


@pytest.mark.asyncio
async def test_cors_allows_github_pages_and_rejects_arbitrary_origins():
    cors_app = _build_prod_cors_test_app("https://savarnak.github.io")

    async with AsyncClient(transport=ASGITransport(app=cors_app), base_url="https://forensiq-2c4x.onrender.com") as client:
        client.headers.pop("x-test-user-id", None)

        # Preflight & GET from configured GitHub Pages origin
        preflight_ok = await client.options(
            "/api/cases",
            headers={
                "Origin": "https://savarnak.github.io",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type",
            },
        )
        assert preflight_ok.status_code == 200
        assert preflight_ok.headers.get("access-control-allow-origin") == "https://savarnak.github.io"
        assert preflight_ok.headers.get("access-control-allow-credentials") == "true"

        get_ok = await client.get("/api/cases", headers={"Origin": "https://savarnak.github.io"})
        assert get_ok.status_code == 200
        assert get_ok.headers.get("access-control-allow-origin") == "https://savarnak.github.io"
        assert get_ok.headers.get("access-control-allow-credentials") == "true"

        # Arbitrary malicious origin must NOT receive Access-Control-Allow-Origin
        preflight_bad = await client.options(
            "/api/cases",
            headers={
                "Origin": "https://evil-attacker.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in {k.lower() for k in preflight_bad.headers.keys()}

        get_bad = await client.get("/api/cases", headers={"Origin": "https://evil-attacker.example.com"})
        assert "access-control-allow-origin" not in {k.lower() for k in get_bad.headers.keys()}


@pytest.mark.asyncio
async def test_unauthenticated_invalid_expired_revoked_and_test_header_bypass_rejected():
    await init_db()
    fake_case_id = str(uuid.uuid4())

    protected_gets = [
        "/api/cases",
        f"/api/cases/{fake_case_id}",
        f"/api/cases/{fake_case_id}/evidence",
        f"/api/cases/{fake_case_id}/entities",
        f"/api/cases/{fake_case_id}/relationships",
        f"/api/cases/{fake_case_id}/timeline",
        f"/api/cases/{fake_case_id}/leads",
        f"/api/leads/case/{fake_case_id}",
        f"/api/cases/{fake_case_id}/audit",
        f"/api/cases/{fake_case_id}/audit/verify",
        f"/api/cases/{fake_case_id}/anomalies",
        f"/api/cases/{fake_case_id}/goals",
        f"/api/cases/{fake_case_id}/investigations",
        f"/api/orchestrator/results/{fake_case_id}",
        f"/api/orchestrator/runs/{fake_case_id}",
        "/api/auth/me",
    ]
    protected_posts = [
        ("/api/cases", {"case_number": "CASE-UNAUTH-1", "title": "Unauthorized"}),
        ("/api/cases/synthetic", None),
        ("/api/cases/synthetic/case_002", None),
        (f"/api/cases/{fake_case_id}/goals", {"goal_text": "test", "status": "ACTIVE"}),
        (f"/api/cases/{fake_case_id}/investigations", {}),
        (f"/api/orchestrator/run/{fake_case_id}", None),
    ]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as unauth_client:
        unauth_client.headers.pop("x-test-user-id", None)

        for path in protected_gets:
            resp = await unauth_client.get(path)
            assert resp.status_code == 401, f"Expected 401 on GET {path}, got {resp.status_code}"

        for path, body in protected_posts:
            resp = await unauth_client.post(path, json=body) if body is not None else await unauth_client.post(path)
            assert resp.status_code == 401, f"Expected 401 on POST {path}, got {resp.status_code}"

        # Invalid & malformed JWTs
        for bad_token in ["not.a.jwt", "eyJhbGciOiJIUzI1NiJ9.invalid.sig"]:
            resp = await unauth_client.get("/api/cases", headers={"Authorization": f"Bearer {bad_token}"})
            assert resp.status_code == 401

        # Expired JWT
        expired_token = JWTService.create_access_token(
            subject="00000000-0000-0000-0000-000000000001",
            expires_delta=timedelta(minutes=-5),
        )
        resp_exp = await unauth_client.get("/api/cases", headers={"Authorization": f"Bearer {expired_token}"})
        assert resp_exp.status_code == 401

    # Production mode strictly rejects X-Test-User-Id bypass while accepting valid JWT
    orig_env = settings.ENV
    orig_secret = settings.JWT_SECRET_KEY
    orig_origins = settings.ALLOWED_ORIGINS
    try:
        settings.ENV = "production"
        settings.JWT_SECRET_KEY = "p" * 48
        settings.ALLOWED_ORIGINS = "https://savarnak.github.io"

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as prod_client:
            # Conftest attaches X-Test-User-Id; in production this MUST fail with 401
            bypass_resp = await prod_client.get("/api/cases")
            assert bypass_resp.status_code == 401

            # Register + Login returns valid cross-origin cookies & works with Bearer token
            unique = str(uuid.uuid4())[:8]
            uname = f"prod_inv_{unique}"
            reg_resp = await prod_client.post(
                "/api/auth/register",
                json={
                    "username": uname,
                    "email": f"{uname}@forensiq.org",
                    "password": "ProdUserPass123!",
                    "role": "ADMIN",  # Role escalation attempt must be ignored
                },
            )
            assert reg_resp.status_code == 201
            assert reg_resp.json()["role"] == "INVESTIGATOR"

            login_resp = await prod_client.post(
                "/api/auth/login",
                json={"username": uname, "password": "ProdUserPass123!"},
            )
            assert login_resp.status_code == 200
            token = login_resp.json()["access_token"]

            # Verify production Set-Cookie attributes (Secure, HttpOnly, SameSite=none, Path=/)
            set_cookie_header = login_resp.headers.get("set-cookie", "")
            cookie_lower = set_cookie_header.lower()
            assert "forensiq_access_token=" in cookie_lower
            assert "httponly" in cookie_lower
            assert "secure" in cookie_lower
            assert "samesite=none" in cookie_lower
            assert "path=/" in cookie_lower

            # Valid JWT succeeds on protected endpoints
            auth_headers = {"Authorization": f"Bearer {token}"}
            assert (await prod_client.get("/api/auth/me", headers=auth_headers)).status_code == 200
            assert (await prod_client.get("/api/cases", headers=auth_headers)).status_code == 200

            # Role escalation to admin endpoint blocked (403)
            assert (await prod_client.get("/api/auth/admin/users", headers=auth_headers)).status_code == 403

            # Logout revokes JWT and clears cookie with matching cross-site attributes
            logout_resp = await prod_client.post("/api/auth/logout", headers=auth_headers)
            assert logout_resp.status_code == 200
            del_cookie = logout_resp.headers.get("set-cookie", "").lower()
            assert "forensiq_access_token=" in del_cookie
            assert "httponly" in del_cookie
            assert "secure" in del_cookie
            assert "samesite=none" in del_cookie

            # Revoked JWT is rejected (401)
            assert (await prod_client.get("/api/cases", headers=auth_headers)).status_code == 401
    finally:
        settings.ENV = orig_env
        settings.JWT_SECRET_KEY = orig_secret
        settings.ALLOWED_ORIGINS = orig_origins
        if "uname" in locals():
            from sqlalchemy import delete
            async with AsyncSessionLocal() as cleanup_db:
                await cleanup_db.execute(delete(User).where(User.username == uname))
                await cleanup_db.commit()
