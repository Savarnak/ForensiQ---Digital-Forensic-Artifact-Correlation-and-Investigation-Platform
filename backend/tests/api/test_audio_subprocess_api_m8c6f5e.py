"""
M8C.6F.5E — Isolated API integration & bypass-prevention tests.

- Uses a disposable temporary SQLite database via dependency override.
- NEVER connects to production Neon PostgreSQL, S3, or argus_local.db.
- Zero real model inference or remote downloads.
"""
from __future__ import annotations

import hashlib
import wave
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.auth import get_current_user
from app.core.config import settings
from app.core.database import Base, get_db
from app.main import app
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User
from app.tools.audio_forensics_tool import AudioForensicsTool
from app.tools.registry import ToolInputSchema


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _write_wav(path: Path, duration_sec: float = 1.0, sr: int = 16000) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(b"\x00\x00" * int(duration_sec * sr))
    return _sha256_file(path)


@pytest_asyncio.fixture
async def api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test_api_m8c6f5e.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(id="u-owner", username="owner", email="o@example.com", hashed_password="x", role="investigator")
    other = User(id="u-other", username="other", email="x@example.com", hashed_password="x", role="investigator")

    wav_a = tmp_path / "a.wav"
    sha_a = _write_wav(wav_a)
    wav_b = tmp_path / "b.wav"
    sha_b = _write_wav(wav_b)

    async with SessionLocal() as s:
        s.add_all([owner, other])
        s.add(Case(id="case-own", case_number="CASE-OWN-1", title="Own Case", created_by_id=owner.id, assigned_investigator_id=owner.id))
        s.add(Evidence(id="ev-a", case_id="case-own", file_name="a.wav", file_path=str(wav_a), file_type="AUDIO", hash_sha256=sha_a, file_size_bytes=str(wav_a.stat().st_size)))
        s.add(Evidence(id="ev-b", case_id="case-own", file_name="b.wav", file_path=str(wav_b), file_type="AUDIO", hash_sha256=sha_b, file_size_bytes=str(wav_b.stat().st_size)))
        s.add(Evidence(id="ev-restricted", case_id="case-own", file_name="r.wav", file_path=str(wav_a), file_type="AUDIO", hash_sha256=sha_a, extracted_metadata={"storage_policy": "RESTRICTED_LOCAL_ONLY"}))
        s.add(Evidence(id="ev-meta", case_id="case-own", file_name="m.wav", file_path="metadata-only://m.wav", file_type="AUDIO", hash_sha256=sha_a, extracted_metadata={"storage_tier": "METADATA_ONLY"}))
        await s.commit()

    async def _override_get_db():
        async with SessionLocal() as s:
            yield s

    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", False)
    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        yield owner, other, wav_a
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_models_status_reports_feature_flag_disabled(api_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        resp = await ac.get("/api/audio/models/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["runtime"]["feature_flag_enabled"] is False
    assert data["runtime"]["inference_available"] is False
    for key in ("asr", "diarization", "event_classification"):
        assert data[key]["feature_flag_enabled"] is False
        assert data[key]["inference_available"] is False
        assert data[key]["application_integration_ready"] is False


@pytest.mark.asyncio
async def test_compare_speakers_returns_capability_unavailable_and_enforces_auth(api_env):
    _, other, _ = api_env
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r_ok = await ac.post("/api/audio/compare-speakers", json={"evidence_id_a": "ev-a", "evidence_id_b": "ev-b"})
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["status"] == "CAPABILITY_UNAVAILABLE"
    assert body["comparisons"] == []
    assert "ECAPA" not in body["message"]

    # Unauthorized user rejected
    app.dependency_overrides[get_current_user] = lambda: other
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r_deny = await ac.post("/api/audio/compare-speakers", json={"evidence_id_a": "ev-a", "evidence_id_b": "ev-b"})
    assert r_deny.status_code in (403, 404)


@pytest.mark.asyncio
async def test_restricted_and_metadata_only_rejected_on_component_endpoints(api_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        for ep in ("/api/audio/transcribe", "/api/audio/diarize", "/api/audio/classify"):
            r1 = await ac.post(ep, json={"evidence_id": "ev-restricted"})
            r2 = await ac.post(ep, json={"evidence_id": "ev-meta"})
            assert r1.status_code == 403
            assert r2.status_code == 403


@pytest.mark.asyncio
async def test_langgraph_audio_tool_does_not_bypass_disabled_policy(api_env):
    _, _, wav_a = api_env
    tool = AudioForensicsTool()
    out = await tool.execute(
        ToolInputSchema(case_id="case-own", evidence_id="ev-a", file_path=str(wav_a), file_type="AUDIO")
    )
    assert out.success is True
    # Only metadata finding produced — zero legacy ASR/Diarization/Event findings
    assert out.findings_extracted == 1
