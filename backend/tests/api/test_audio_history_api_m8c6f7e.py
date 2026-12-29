"""
M8C.6F.7E — Read-only Audio Analysis History & Forensic Traceability API tests.

- Uses a disposable temporary SQLite database via dependency override.
- NEVER connects to production Neon PostgreSQL, S3, or argus_local.db.
- Zero real model inference or remote downloads.
"""
from __future__ import annotations

import hashlib
import wave
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.future import select

from app.core.auth import get_current_user
from app.core.config import settings
from app.core.database import Base, get_db
from app.main import app
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.audit import AuditEvent
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User, UserRole


def _write_wav(path: Path, duration_sec: float = 1.0, sr: int = 16000) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(b"\x00\x00" * int(duration_sec * sr))
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


@pytest_asyncio.fixture
async def history_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test_history_m8c6f7e.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    owner = User(
        id="u-owner",
        username="owner",
        email="owner@example.com",
        hashed_password="x",
        role=UserRole.INVESTIGATOR,
    )
    other = User(
        id="u-other",
        username="other",
        email="other@example.com",
        hashed_password="x",
        role=UserRole.INVESTIGATOR,
    )

    wav_a = tmp_path / "sample_a.wav"
    sha_a = _write_wav(wav_a)
    wav_b = tmp_path / "sample_b.wav"
    sha_b = _write_wav(wav_b)

    t0 = datetime(2026, 12, 29, 10, 0, 0)
    t1 = t0 + timedelta(minutes=5)
    t2 = t0 + timedelta(minutes=10)

    async with SessionLocal() as s:
        s.add_all([owner, other])
        s.add(Case(id="case-a", case_number="CASE-HIST-A", title="Case A", created_by_id=owner.id, assigned_investigator_id=owner.id))
        s.add(Case(id="case-b", case_number="CASE-HIST-B", title="Case B", created_by_id=other.id, assigned_investigator_id=other.id))
        s.add(Evidence(id="ev-a", case_id="case-a", file_name="sample_a.wav", file_path=str(wav_a), file_type="AUDIO", hash_sha256=sha_a, file_size_bytes=str(wav_a.stat().st_size)))
        s.add(Evidence(id="ev-a2", case_id="case-a", file_name="sample_b.wav", file_path=str(wav_b), file_type="AUDIO", hash_sha256=sha_b, file_size_bytes=str(wav_b.stat().st_size)))
        s.add(Evidence(id="ev-restricted", case_id="case-a", file_name="r.wav", file_path=str(wav_a), file_type="AUDIO", hash_sha256=sha_a, extracted_metadata={"storage_policy": "RESTRICTED_LOCAL_ONLY"}))
        s.add(Evidence(id="ev-meta", case_id="case-a", file_name="m.wav", file_path="metadata-only://m.wav", file_type="AUDIO", hash_sha256=sha_a, extracted_metadata={"storage_tier": "METADATA_ONLY"}))
        s.add(Evidence(id="ev-other-case", case_id="case-b", file_name="other.wav", file_path=str(wav_b), file_type="AUDIO", hash_sha256=sha_b, file_size_bytes=str(wav_b.stat().st_size)))

        # 3 analyses on ev-a (FAILED oldest, PARTIAL tied timestamp, COMPLETED latest)
        a_failed = AudioAnalysis(
            id="an-0001-failed",
            evidence_id="ev-a",
            case_id="case-a",
            status="FAILED",
            requested_tasks=["transcribe", "diarize", "classify"],
            duration_sec=9.184,
            sha256_verified=True,
            asr_status="FAILED",
            diarization_status="NOT_RUN",
            event_status="NOT_RUN",
            error_message="Synthetic failure",
            total_execution_ms=1200.0,
            speaker_embeddings={"SPEAKER_00": [0.1, 0.2, 0.3]},
            signal_metrics={"audio_path": "C:/secret/path.wav", "executable": "C:/venv/python.exe"},
            created_by="owner",
            created_at=t0,
            completed_at=t0 + timedelta(seconds=2),
        )
        a_partial = AudioAnalysis(
            id="an-0002-partial",
            evidence_id="ev-a",
            case_id="case-a",
            status="PARTIAL",
            requested_tasks=["transcribe", "classify"],
            duration_sec=9.184,
            sha256_verified=True,
            asr_status="COMPLETED",
            diarization_status="NOT_RUN",
            event_status="COMPLETED",
            detected_language="ta",
            full_transcript="historical partial transcript",
            audio_events=[{"label": "speech", "class_id": 0, "score": 0.640477}],
            signal_metrics={
                "audio_worker_analysis": {
                    "requested_workers": ["whisper", "ast"],
                    "workers": {
                        "ast": {
                            "status": "COMPLETED",
                            "results": {
                                "threshold": 0.35,
                                "windows": [
                                    {
                                        "window_index": 0,
                                        "start_sec": 0.0,
                                        "end_sec": 9.184,
                                        "detected_events": [{"label": "speech", "class_id": 0, "score": 0.640477}],
                                    }
                                ],
                            },
                            "working_dir": "C:/tmp/secret_work",
                        }
                    },
                }
            },
            speaker_embeddings={"SPEAKER_00": [0.9, 0.8, 0.7]},
            total_execution_ms=5400.0,
            created_by="owner",
            created_at=t1,
            completed_at=t1 + timedelta(seconds=5),
        )
        a_completed = AudioAnalysis(
            id="an-0003-completed",
            evidence_id="ev-a",
            case_id="case-a",
            status="COMPLETED",
            requested_tasks=["transcribe", "diarize", "classify"],
            duration_sec=9.184,
            sha256_verified=True,
            asr_status="COMPLETED",
            diarization_status="COMPLETED",
            event_status="COMPLETED",
            detected_language="en",
            full_transcript="latest completed transcript",
            speaker_count=2,
            audio_events=[{"label": "siren", "class_id": 2, "score": 0.8123}],
            total_execution_ms=12000.0,
            created_by="owner",
            created_at=t2,
            completed_at=t2 + timedelta(seconds=12),
        )
        # Cross-case corrupted record (case_id != evidence.case_id)
        a_mismatch = AudioAnalysis(
            id="an-9999-mismatch",
            evidence_id="ev-a",
            case_id="case-b",
            status="COMPLETED",
            requested_tasks=["classify"],
            asr_status="NOT_RUN",
            diarization_status="NOT_RUN",
            event_status="COMPLETED",
            created_by="other",
            created_at=t2 + timedelta(minutes=5),
        )
        # Tied-timestamp analysis to verify deterministic ID tiebreak
        a_partial_tie = AudioAnalysis(
            id="an-0002z-tie",
            evidence_id="ev-a",
            case_id="case-a",
            status="PARTIAL",
            requested_tasks=["diarize"],
            asr_status="NOT_RUN",
            diarization_status="COMPLETED",
            event_status="NOT_RUN",
            total_execution_ms=3000.0,
            created_by="owner",
            created_at=t1,
            completed_at=t1 + timedelta(seconds=3),
        )
        # Other case analysis
        a_other = AudioAnalysis(
            id="an-other-case",
            evidence_id="ev-other-case",
            case_id="case-b",
            status="COMPLETED",
            requested_tasks=["transcribe"],
            asr_status="COMPLETED",
            diarization_status="NOT_RUN",
            event_status="NOT_RUN",
            created_by="other",
            created_at=t2,
        )
        s.add_all([a_failed, a_partial, a_partial_tie, a_completed, a_mismatch, a_other])
        s.add(
            AudioCorrelation(
                id="corr-partial",
                case_id="case-a",
                analysis_id="an-0002-partial",
                source_evidence_id="ev-a",
                correlation_method="ENTITY_OVERLAP",
                summary="Historical partial correlation",
                confidence=0.77,
                verification_status="PENDING_REVIEW",
            )
        )
        s.add(
            AudioCorrelation(
                id="corr-latest",
                case_id="case-a",
                analysis_id="an-0003-completed",
                source_evidence_id="ev-a",
                correlation_method="TEMPORAL_PROXIMITY",
                summary="Latest correlation",
                confidence=0.91,
                verification_status="PENDING_REVIEW",
            )
        )
        await s.commit()

    async def _override_get_db():
        async with SessionLocal() as s:
            yield s

    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", False)
    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        yield SessionLocal, owner, other
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_history_pagination_ordering_and_latest_compat(history_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        p1 = await ac.get("/api/audio/ev-a/analyses?page=1&limit=2")
        p2 = await ac.get("/api/audio/ev-a/analyses?page=2&limit=2")
        latest = await ac.get("/api/audio/ev-a/results")

    assert p1.status_code == 200
    d1 = p1.json()
    assert d1["total"] == 4  # excludes cross-case mismatch
    assert d1["page"] == 1
    assert d1["limit"] == 2
    assert d1["total_pages"] == 2
    assert [i["id"] for i in d1["items"]] == ["an-0003-completed", "an-0002z-tie"]
    assert d1["items"][0]["is_latest"] is True
    assert d1["items"][1]["is_latest"] is False

    assert p2.status_code == 200
    d2 = p2.json()
    assert [i["id"] for i in d2["items"]] == ["an-0002-partial", "an-0001-failed"]
    assert d2["items"][1]["has_error"] is True

    # Existing latest_analysis compatibility
    assert latest.status_code == 200
    lr = latest.json()
    assert lr["latest_analysis"]["id"] == "an-0003-completed"
    assert lr["analyses_count"] == 4
    assert [c["id"] for c in lr["correlations"]] == ["corr-latest"]


@pytest.mark.asyncio
async def test_historical_detail_scoped_correlations_and_sanitization(history_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r = await ac.get("/api/audio/analyses/an-0002-partial")

    assert r.status_code == 200
    body = r.json()
    assert body["is_latest"] is False
    assert body["correlations_scope"] == "ANALYSIS_SCOPED"
    assert body["analysis"]["id"] == "an-0002-partial"
    assert body["analysis"]["full_transcript"] == "historical partial transcript"
    assert body["analysis"]["audio_events"][0]["score"] == pytest.approx(0.640477)
    win = body["analysis"]["signal_metrics"]["audio_worker_analysis"]["workers"]["ast"]["results"]["windows"][0]
    assert win["start_sec"] == 0.0
    assert win["end_sec"] == 9.184
    assert [c["id"] for c in body["correlations"]] == ["corr-partial"]

    # Sensitive fields stripped
    text = r.text
    assert "speaker_embeddings" not in text
    assert "secret_work" not in text
    assert "C:/tmp" not in text


@pytest.mark.asyncio
async def test_failed_analysis_sanitizes_paths(history_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r = await ac.get("/api/audio/analyses/an-0001-failed")
    assert r.status_code == 200
    body = r.json()
    assert body["analysis"]["status"] == "FAILED"
    assert body["analysis"]["error_message"] == "Synthetic failure"
    assert "audio_path" not in body["analysis"]["signal_metrics"]
    assert "executable" not in body["analysis"]["signal_metrics"]
    assert "speaker_embeddings" not in body["analysis"]


@pytest.mark.asyncio
async def test_analysis_specific_report_export_and_isolation(history_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r_hist = await ac.get("/api/audio/ev-a/report?analysis_id=an-0002-partial")
        r_latest = await ac.get("/api/audio/ev-a/report")
        r_cross_ev = await ac.get("/api/audio/ev-a2/report?analysis_id=an-0002-partial")
        r_missing = await ac.get("/api/audio/ev-a/report?analysis_id=does-not-exist")

    assert r_hist.status_code == 200
    rep = r_hist.json()
    assert rep["analysis_provenance"]["analysis_id"] == "an-0002-partial"
    assert [c["id"] for c in rep["correlations"]] == ["corr-partial"]
    assert "secret_work" not in r_hist.text

    assert r_latest.status_code == 200
    assert r_latest.json()["analysis_provenance"]["analysis_id"] == "an-0003-completed"

    assert r_cross_ev.status_code == 404
    assert r_missing.status_code == 404


@pytest.mark.asyncio
async def test_authorization_restricted_metadata_and_cross_case(history_env):
    _, _, other = history_env
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        assert (await ac.get("/api/audio/ev-restricted/analyses")).status_code == 403
        assert (await ac.get("/api/audio/ev-meta/analyses")).status_code == 403
        assert (await ac.get("/api/audio/analyses/an-9999-mismatch")).status_code == 403
        assert (await ac.get("/api/audio/analyses/nonexistent-id")).status_code == 404
        assert (await ac.get("/api/audio/analyses/an-other-case")).status_code in (403, 404)

    # Unauthorized user blocked
    app.dependency_overrides[get_current_user] = lambda: other
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        assert (await ac.get("/api/audio/ev-a/analyses")).status_code in (403, 404)
        assert (await ac.get("/api/audio/analyses/an-0002-partial")).status_code in (403, 404)

    # Unauthenticated access rejected
    app.dependency_overrides.pop(get_current_user, None)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        assert (await ac.get("/api/audio/ev-a/analyses")).status_code == 401
        assert (await ac.get("/api/audio/analyses/an-0002-partial")).status_code == 401


@pytest.mark.asyncio
async def test_history_retrieval_causes_zero_mutations(history_env):
    SessionLocal, _, _ = history_env
    async with SessionLocal() as s:
        before_an = (await s.execute(select(func.count(AudioAnalysis.id)))).scalar()
        before_corr = (await s.execute(select(func.count(AudioCorrelation.id)))).scalar()
        before_audit = (await s.execute(select(func.count(AuditEvent.id)))).scalar()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        assert (await ac.get("/api/audio/ev-a/analyses")).status_code == 200
        assert (await ac.get("/api/audio/analyses/an-0002-partial")).status_code == 200
        assert (await ac.get("/api/audio/ev-a/report?analysis_id=an-0002-partial")).status_code == 200

    async with SessionLocal() as s:
        after_an = (await s.execute(select(func.count(AudioAnalysis.id)))).scalar()
        after_corr = (await s.execute(select(func.count(AudioCorrelation.id)))).scalar()
        after_audit = (await s.execute(select(func.count(AuditEvent.id)))).scalar()

    assert after_an == before_an
    assert after_corr == before_corr
    assert after_audit == before_audit


@pytest.mark.asyncio
async def test_string_embedded_paths_and_credentials_redacted(history_env):
    SessionLocal, _, _ = history_env
    async with SessionLocal() as s:
        s.add(
            AudioAnalysis(
                id="an-leak-test",
                evidence_id="ev-a",
                case_id="case-a",
                status="FAILED",
                requested_tasks=["transcribe"],
                asr_status="FAILED",
                diarization_status="NOT_RUN",
                event_status="NOT_RUN",
                error_message="Failed opening C:\\Users\\secret\\audio.wav with token=supersecret123",
                warnings=["Cached under /home/alice/cache/model and Bearer eyJhbGciOiJIUzI1NiJ9.abc"],
                created_by="owner",
                created_at=datetime(2026, 12, 29, 12, 0, 0),
            )
        )
        await s.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r = await ac.get("/api/audio/analyses/an-leak-test")
    assert r.status_code == 200
    body = r.json()
    assert "C:\\Users\\secret" not in r.text
    assert "supersecret123" not in r.text
    assert "/home/alice/cache" not in r.text
    assert "eyJhbGciOiJIUzI1NiJ9" not in r.text
    assert "[REDACTED_PATH]" in body["analysis"]["error_message"]
    assert "[REDACTED_CREDENTIAL]" in body["analysis"]["error_message"]


@pytest.mark.asyncio
async def test_failed_and_not_run_components_do_not_leak_other_analyses(history_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r_failed = await ac.get("/api/audio/analyses/an-0001-failed")
        r_tie = await ac.get("/api/audio/analyses/an-0002z-tie")

    assert r_failed.status_code == 200
    f_an = r_failed.json()["analysis"]
    assert f_an["asr_status"] == "FAILED"
    assert f_an["full_transcript"] is None
    assert f_an["transcript_segments"] == []
    assert f_an["diarization_status"] == "NOT_RUN"
    assert f_an["speaker_segments"] == []
    assert f_an["event_status"] == "NOT_RUN"
    assert f_an["audio_events"] == []
    assert r_failed.json()["correlations"] == []

    assert r_tie.status_code == 200
    t_an = r_tie.json()["analysis"]
    assert t_an["asr_status"] == "NOT_RUN"
    assert t_an["full_transcript"] is None
    assert t_an["event_status"] == "NOT_RUN"
    assert t_an["audio_events"] == []
    assert t_an["asr_model_name"] is None
    assert r_tie.json()["correlations"] == []
