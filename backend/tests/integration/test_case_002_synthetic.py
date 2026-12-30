import hashlib
import uuid
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import Base, get_db
from app.core.jwt import JWTService
from app.core.security import PasswordSecurity
from app.main import app
from app.models.user import User, UserRole
from app.parsers.linux.auth_parser import AuthLogParser

SYNTHETIC_CASE_002_DIR = Path(__file__).resolve().parents[3] / "data" / "synthetic_cases" / "case_002"


@pytest.mark.asyncio
async def test_load_synthetic_case_002_endpoint(tmp_path: Path, monkeypatch):
    """Validates synthetic Case 002 (Citadel) initialization and evidence ingestion in isolation."""
    # Verify the synthetic auth.log fixture parses cleanly before loading via API
    auth_log_path = SYNTHETIC_CASE_002_DIR / "auth.log"
    assert auth_log_path.is_file(), "Synthetic auth.log fixture is missing"
    auth_bytes = auth_log_path.read_bytes()
    expected_auth_sha256 = hashlib.sha256(auth_bytes).hexdigest()

    parsed_events = AuthLogParser.parse(
        content=auth_bytes.decode("utf-8"),
        file_name="auth.log",
    )
    event_types = [e["event_type"] for e in parsed_events]
    assert "SSH_LOGIN_FAILURE" in event_types
    assert "SSH_LOGIN_SUCCESS" in event_types
    assert "SUDO_COMMAND_EXECUTION" in event_types
    assert any("session opened" in e["raw_message"] for e in parsed_events)
    assert any("session closed" in e["raw_message"] for e in parsed_events)

    # Isolate DB and evidence storage so stale local DB rows cannot mask missing/new fixtures
    db_file = tmp_path / f"case_002_synth_{uuid.uuid4().hex[:8]}.db"
    ev_dir = tmp_path / "evidence_storage"
    ev_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(ev_dir))

    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def _override_get_db():
        async with session_factory() as session:
            yield session

    async with session_factory() as session:
        test_user = User(
            id=str(uuid.uuid4()),
            username=f"case002_inv_{uuid.uuid4().hex[:6]}",
            email=f"case002_inv_{uuid.uuid4().hex[:6]}@forensiq.local",
            hashed_password=PasswordSecurity.hash_password("Pass1234!"),
            role=UserRole.INVESTIGATOR,
            is_active=True,
        )
        session.add(test_user)
        await session.commit()
    headers = {
        "Authorization": f"Bearer {JWTService.create_access_token(subject=test_user.id, claims={'role': test_user.role.value})}"
    }

    previous_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            res = await client.post("/api/cases/synthetic/case_002", headers=headers)
            assert res.status_code == 201, f"Failed to load synthetic case 002: {res.text}"
            data = res.json()
            assert data["case_number"] == "CASE-2026-SYNTH-002"
            case_id = data["id"]

            # Verify ingested evidence files
            ev_res = await client.get(f"/api/cases/{case_id}/evidence", headers=headers)
            assert ev_res.status_code == 200
            ev_payload = ev_res.json()
            ev_items = ev_payload["items"] if isinstance(ev_payload, dict) and "items" in ev_payload else ev_payload
            assert len(ev_items) == 5
            fnames = [e["file_name"] for e in ev_items]
            assert "auth.log" in fnames
            assert "bash_history.txt" in fnames
            assert "network_conns.csv" in fnames
            assert "users_accounts.csv" in fnames
            assert "threat_intel.json" in fnames

            # Verify auth.log evidence record carries the matching SHA-256 hash
            auth_ev = next(e for e in ev_items if e["file_name"] == "auth.log")
            assert auth_ev["hash_sha256"] == expected_auth_sha256

            # Verify all evidence hashes are valid 64-char hex SHA-256 strings
            for e in ev_items:
                h = e.get("hash_sha256")
                assert isinstance(h, str) and len(h) == 64

            # Verify initial audit trail
            audit_res = await client.get(f"/api/cases/{case_id}/audit", headers=headers)
            assert audit_res.status_code == 200
            audit_events = audit_res.json()
            assert len(audit_events) >= 5

            # Verify hash chain
            verify_res = await client.get(f"/api/cases/{case_id}/audit/verify", headers=headers)
            assert verify_res.status_code == 200
            assert verify_res.json()["verified"] is True

            # Verify repeated loading behaves deterministically (reuses/does not fail)
            res_repeat = await client.post("/api/cases/synthetic/case_002", headers=headers)
            assert res_repeat.status_code == 201
            assert res_repeat.json()["id"] == case_id
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous_override
        await engine.dispose()
