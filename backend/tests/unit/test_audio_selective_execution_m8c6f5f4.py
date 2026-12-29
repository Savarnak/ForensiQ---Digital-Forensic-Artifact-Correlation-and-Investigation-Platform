"""
M8C.6F.5F.4 — Selective audio worker execution and non-destructive
result persistence regression tests.

Zero real AI models, zero production Neon/S3/argus_local.db access.
"""
from __future__ import annotations

import hashlib
import uuid
import wave
from pathlib import Path
from typing import List

import pytest
import pytest_asyncio
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import Base
from app.models.audio_evidence import AudioAnalysis
from app.models.case import Case
from app.models.evidence import Evidence
from app.services.audio.audio_analysis_pipeline import AudioAnalysisPipeline
from app.services.audio.worker_contracts import AudioWorkerRequest, AudioWorkerResponse
from app.services.audio.worker_orchestrator import (
    AudioOrchestrationRequest,
    orchestrate_audio_workers,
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


def _ok_worker_resp(wreq: AudioWorkerRequest) -> AudioWorkerResponse:
    if wreq.worker_type == "whisper":
        res = {"detected_language": "en", "full_transcript": "fresh transcript", "segments": [{"start_sec": 0.0, "end_sec": 1.0, "text": "fresh transcript"}]}
        prov = "fine_tuned"
    elif wreq.worker_type == "community1":
        res = {"speaker_count": 1, "anonymous_speakers": ["SPEAKER_00"], "segments": [{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 1.0, "duration_sec": 1.0}]}
        prov = "pretrained"
    else:
        res = {"threshold": 0.35, "events": [{"label": "vehicle_sound", "score": 0.7, "class_id": 4}], "windows": []}
        prov = "fine_tuned"
    return AudioWorkerResponse(
        job_id=wreq.job_id,
        case_id=wreq.case_id,
        evidence_id=wreq.evidence_id,
        worker_type=wreq.worker_type,
        input_audio_sha256=wreq.audio_sha256,
        status="COMPLETED",
        model_provenance=prov,
        model_revision="rev1",
        checkpoint_integrity_status="verified",
        execution_ms=10.0,
        results=res,
    )


def test_empty_and_duplicate_worker_selection_rejected(tmp_path: Path):
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    base = {
        "analysis_id": "an-1",
        "case_id": "c-1",
        "evidence_id": "e-1",
        "working_copy_path": str(audio),
        "working_copy_root": str(tmp_path),
        "expected_audio_sha256": sha,
        "duration_sec": 1.0,
    }
    with pytest.raises(ValidationError):
        AudioOrchestrationRequest.model_validate({**base, "requested_workers": []})
    with pytest.raises(ValidationError):
        AudioOrchestrationRequest.model_validate({**base, "requested_workers": ["whisper", "whisper"]})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "requested,expected_unrequested",
    [
        (["whisper"], ["community1", "ast"]),
        (["community1"], ["whisper", "ast"]),
        (["ast"], ["whisper", "community1"]),
        (["whisper", "community1", "ast"], []),
    ],
)
async def test_selective_orchestration_invokes_only_requested_workers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requested: List[str], expected_unrequested: List[str]
):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    called: List[str] = []

    async def invoker(wreq: AudioWorkerRequest, **_kw):
        called.append(wreq.worker_type)
        return _ok_worker_resp(wreq)

    req = AudioOrchestrationRequest(
        analysis_id="an-sel",
        case_id="c-sel",
        evidence_id="e-sel",
        working_copy_path=str(audio),
        working_copy_root=str(tmp_path),
        expected_audio_sha256=sha,
        duration_sec=5.0,
        requested_workers=requested,  # type: ignore[arg-type]
    )
    resp = await orchestrate_audio_workers(req, worker_invoker=invoker)
    assert called == requested
    assert resp.status == "COMPLETED"
    assert resp.requested_workers == requested
    assert resp.unrequested_workers == expected_unrequested
    assert set(resp.workers.keys()) == set(requested)


@pytest_asyncio.fixture
async def iso_session(tmp_path: Path):
    db_path = tmp_path / "test_selective_m8c6f5f4.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with SessionLocal() as s:
        yield s
    await engine.dispose()


@pytest.mark.asyncio
async def test_non_destructive_selective_pipeline_update(iso_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    case = Case(id="c-nd", case_number=f"CN-ND-{uuid.uuid4().hex[:6]}", title="Non-destructive test")
    wav = tmp_path / "nd.wav"
    sha = _write_wav(wav)
    ev = Evidence(id="e-nd", case_id=case.id, file_name=wav.name, file_path=str(wav), file_type="AUDIO", hash_sha256=sha, file_size_bytes=str(wav.stat().st_size))
    an = AudioAnalysis(
        id="an-nd",
        evidence_id=ev.id,
        case_id=case.id,
        status="PROCESSING",
        requested_tasks=["transcribe"],
        sha256_hash=sha,
        sha256_verified=True,
        duration_sec=1.0,
        # Pre-existing verified diarization & AST results MUST be preserved on transcribe-only!
        diarization_status="COMPLETED",
        speaker_count=2,
        speaker_segments=[{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 1.0}],
        event_status="COMPLETED",
        audio_events=[{"label": "footsteps", "score": 0.65}],
    )
    iso_session.add_all([case, ev, an])
    await iso_session.commit()

    called_workers: List[str] = []

    async def fake_orch(req: AudioOrchestrationRequest):
        called_workers.extend(req.requested_workers)
        return await orchestrate_audio_workers(
            req,
            worker_invoker=lambda wreq, **_kw: _async_return(_ok_worker_resp(wreq)),
        )

    async def _async_return(val):
        return val

    monkeypatch.setattr("app.services.audio.audio_analysis_pipeline.orchestrate_audio_workers", fake_orch)
    out = await AudioAnalysisPipeline.execute_analysis(
        iso_session,
        an.id,
        run_asr=True,
        run_diarization=False,
        run_event_classification=False,
        run_correlation=False,
        actor="tester",
    )
    assert called_workers == ["whisper"]
    assert out.status == "COMPLETED"
    assert out.asr_status == "COMPLETED"
    assert out.full_transcript == "fresh transcript"
    # Unrequested existing results MUST remain preserved!
    assert out.diarization_status == "COMPLETED"
    assert out.speaker_count == 2
    assert out.event_status == "COMPLETED"
    assert out.audio_events == [{"label": "footsteps", "score": 0.65}]
