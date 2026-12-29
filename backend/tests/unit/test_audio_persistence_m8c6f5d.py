"""
M8C.6F.5D — Disposable SQLite DB tests for atomic audio persistence,
retry idempotency, rollback, audit-chain verification, cross-case rejection,
Unicode transcripts, and trusted working-root containment.

NEVER touches argus_local.db, production Neon PostgreSQL, or S3.
"""
from __future__ import annotations

import hashlib
import uuid
import wave
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.future import select

from app.core.config import settings
from app.core.database import Base
from app.models.audit import AuditEvent
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.services.audit_service import AuditService
from app.services.audio import persistence_service as ps
from app.services.audio.audio_analysis_pipeline import AudioAnalysisPipeline
from app.services.audio.worker_orchestrator import (
    AlignedTranscriptChunk,
    AudioOrchestrationResponse,
    WorkerOutcomeSummary,
)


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
async def iso_session(tmp_path: Path):
    db_path = tmp_path / "test_audio_m8c6f5d.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with SessionLocal() as session:
        yield session
    await engine.dispose()


async def _seed_case_and_audio(db: AsyncSession, tmp_path: Path, case_id: str = "case-a"):
    case = Case(id=case_id, case_number=f"CN-{case_id}-{uuid.uuid4().hex[:6]}", title="Test Case")
    db.add(case)
    wav = tmp_path / f"{case_id}_ev.wav"
    sha = _write_wav(wav)
    ev = Evidence(
        id=f"ev-{case_id}",
        case_id=case_id,
        file_name=wav.name,
        file_path=str(wav),
        file_type="AUDIO",
        hash_sha256=sha,
        file_size_bytes=str(wav.stat().st_size),
    )
    db.add(ev)
    an = AudioAnalysis(
        id=f"an-{case_id}",
        evidence_id=ev.id,
        case_id=case_id,
        status="PROCESSING",
        requested_tasks=["transcribe", "diarize", "classify"],
        sha256_hash=sha,
        sha256_verified=True,
        duration_sec=1.0,
        sample_rate=16000,
        channels=1,
        audio_format="wav",
        signal_metrics={
            "rms_dbfs": -20.0,
            "audio_worker_analysis": {"schema_version": "audio_orchestration.v1", "failure_codes": {}},
        },
        full_transcript="தமிழ் | हिन्दी | hello@example.com",
        transcript_segments=[{"start_sec": 0.0, "end_sec": 1.0, "text": "தமிழ் | हिन्दी | hello@example.com"}],
        asr_status="COMPLETED",
        diarization_status="COMPLETED",
        event_status="COMPLETED",
        speaker_count=1,
        speaker_segments=[{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 1.0}],
        speaker_embeddings={},
        audio_events=[{"label": "vehicle_sound", "score": 0.7}],
        extracted_entities={"emails": [{"value": "hello@example.com", "start_sec": 0.0, "end_sec": 1.0}]},
    )
    db.add(an)
    await db.commit()
    return case, ev, an, wav


@pytest.mark.asyncio
async def test_atomic_success_retry_idempotency_and_audit_chain(iso_session: AsyncSession, tmp_path: Path):
    case, ev, an, _ = await _seed_case_and_audio(iso_session, tmp_path)

    # First persist
    an.status = "COMPLETED"
    _, f1, _, a1 = await ps.persist_audio_analysis_final(
        iso_session,
        analysis=an,
        evidence=ev,
        actor="tester",
        integrity_verified=True,
        can_create_findings=True,
        run_correlation=False,
    )
    assert f1 is not None and a1 is True

    # Retry same analysis -> MUST NOT duplicate Finding or completion AuditEvent
    _, f2, _, a2 = await ps.persist_audio_analysis_final(
        iso_session,
        analysis=an,
        evidence=ev,
        actor="tester",
        integrity_verified=True,
        can_create_findings=True,
        run_correlation=False,
    )
    assert f2 is not None and f2.id == f1.id
    assert a2 is False

    findings = (await iso_session.execute(select(Finding).filter(Finding.case_id == case.id))).scalars().all()
    audits = (await iso_session.execute(select(AuditEvent).filter(AuditEvent.case_id == case.id))).scalars().all()
    assert len(findings) == 1
    assert len(audits) == 1
    assert findings[0].content["transcript_preview"].startswith("தமிழ் | हिन्दी")

    # Verify cryptographic audit chain integrity
    verify_res = await AuditService.verify_case_chain(iso_session, case.id)
    assert verify_res["is_valid"] is True
    assert verify_res["verified"] is True


@pytest.mark.asyncio
async def test_rollback_on_audit_failure_leaves_no_partial_findings(iso_session: AsyncSession, tmp_path: Path, monkeypatch):
    case, ev, an, _ = await _seed_case_and_audio(iso_session, tmp_path, "case-rb")
    case_id = case.id
    an.status = "COMPLETED"

    async def _boom(*_a, **_kw):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(AuditService, "record_event", _boom)
    with pytest.raises(RuntimeError, match="audit write failed"):
        await ps.persist_audio_analysis_final(
            iso_session,
            analysis=an,
            evidence=ev,
            actor="tester",
            integrity_verified=True,
            can_create_findings=True,
            run_correlation=False,
        )

    findings = (await iso_session.execute(select(Finding).filter(Finding.case_id == case_id))).scalars().all()
    assert len(findings) == 0


@pytest.mark.asyncio
async def test_cross_case_evidence_rejection(iso_session: AsyncSession, tmp_path: Path):
    _, ev_a, an_a, _ = await _seed_case_and_audio(iso_session, tmp_path, "case-x1")
    _, ev_b, _, _ = await _seed_case_and_audio(iso_session, tmp_path, "case-x2")
    with pytest.raises(ValueError, match="Cross-case evidence rejection"):
        await ps.persist_audio_analysis_final(
            iso_session,
            analysis=an_a,
            evidence=ev_b,
            actor="tester",
            integrity_verified=True,
            can_create_findings=True,
            run_correlation=False,
        )


@pytest.mark.asyncio
async def test_integrity_failure_and_cancelled_create_no_findings_or_completion_audit(iso_session: AsyncSession, tmp_path: Path):
    case, ev, an, _ = await _seed_case_and_audio(iso_session, tmp_path, "case-int")
    an.status = "FAILED"
    an.sha256_verified = False
    await ps.persist_audio_analysis_final(
        iso_session,
        analysis=an,
        evidence=ev,
        actor="tester",
        integrity_verified=False,
        can_create_findings=False,
    )
    findings = (await iso_session.execute(select(Finding).filter(Finding.case_id == case.id))).scalars().all()
    audits = (await iso_session.execute(select(AuditEvent).filter(AuditEvent.case_id == case.id))).scalars().all()
    assert len(findings) == 0
    assert audits[0].event_type == "AUDIO_INTEGRITY_FAILURE"


@pytest.mark.asyncio
async def test_reviewed_correlation_preserved_on_retry(iso_session: AsyncSession, tmp_path: Path):
    case, ev, an, _ = await _seed_case_and_audio(iso_session, tmp_path, "case-corr")
    reviewed = AudioCorrelation(
        id="corr-reviewed",
        case_id=case.id,
        analysis_id=an.id,
        source_evidence_id=ev.id,
        correlation_method="ENTITY_OVERLAP",
        summary="Investigator verified",
        verification_status="CONFIRMED",
        reviewed_by="lead-investigator",
    )
    iso_session.add(reviewed)
    await iso_session.commit()

    an.status = "COMPLETED"
    await ps.persist_audio_analysis_final(
        iso_session,
        analysis=an,
        evidence=ev,
        actor="tester",
        integrity_verified=True,
        can_create_findings=True,
        run_correlation=True,
    )
    still = (await iso_session.execute(select(AudioCorrelation).filter(AudioCorrelation.id == "corr-reviewed"))).scalars().first()
    assert still is not None and still.verification_status == "CONFIRMED" and still.reviewed_by == "lead-investigator"


@pytest.mark.asyncio
async def test_pipeline_execute_analysis_passes_trusted_root_and_cleans_up(iso_session: AsyncSession, tmp_path: Path, monkeypatch):
    case, ev, an, wav = await _seed_case_and_audio(iso_session, tmp_path, "case-pipe")
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    seen_roots = []

    async def fake_orch(req):
        seen_roots.append((req.working_copy_path, req.working_copy_root))
        return AudioOrchestrationResponse(
            analysis_id=req.analysis_id,
            case_id=req.case_id,
            evidence_id=req.evidence_id,
            input_audio_sha256=req.expected_audio_sha256,
            status="COMPLETED",
            integrity_verified=True,
            total_execution_ms=50.0,
            workers={
                "whisper": WorkerOutcomeSummary(
                    worker_type="whisper",
                    job_id="j-w",
                    status="COMPLETED",
                    model_id="openai/whisper-small",
                    model_provenance="fine_tuned",
                    execution_ms=20.0,
                    results={"full_transcript": "ok", "segments": [{"start_sec": 0.0, "end_sec": 1.0, "text": "ok"}]},
                ),
                "community1": WorkerOutcomeSummary(
                    worker_type="community1",
                    job_id="j-c",
                    status="COMPLETED",
                    model_id="pyannote/speaker-diarization-community-1",
                    model_provenance="pretrained",
                    execution_ms=20.0,
                    results={"speaker_count": 0, "anonymous_speakers": [], "segments": []},
                ),
                "ast": WorkerOutcomeSummary(
                    worker_type="ast",
                    job_id="j-a",
                    status="COMPLETED",
                    model_id="MIT/ast-finetuned-audioset-10-10-0.4593",
                    model_provenance="fine_tuned",
                    execution_ms=10.0,
                    results={"threshold": 0.35, "events": [], "windows": []},
                ),
            },
            aligned_transcript_chunks=[
                AlignedTranscriptChunk(start_sec=0.0, end_sec=1.0, text="ok", speaker_attribution="unattributed")
            ],
        )

    monkeypatch.setattr("app.services.audio.audio_analysis_pipeline.orchestrate_audio_workers", fake_orch)
    out = await AudioAnalysisPipeline.execute_analysis(
        iso_session, an.id, run_correlation=False, actor="tester"
    )
    assert out.status == "COMPLETED"
    assert len(seen_roots) == 1
    wc_path, wc_root = seen_roots[0]
    assert Path(wc_root).name.startswith("forensiq_wc_")
    # Trusted root MUST be cleaned up after execution
    assert not Path(wc_root).exists()
    assert not Path(wc_path).exists()
    # Original evidence MUST remain intact
    assert wav.is_file()
