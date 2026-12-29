"""
M8C.6F.5B — Isolated unit tests for the sequential audio worker orchestrator.

Uses synthetic WAV files and mocked async worker responses.
Zero real AI models, zero DB/S3/network calls.
"""
from __future__ import annotations

import asyncio
import hashlib
import threading
import wave
from pathlib import Path
from typing import Dict, List

import pytest

from app.core.config import settings
from app.services.audio.worker_contracts import AudioWorkerRequest, AudioWorkerResponse
from app.services.audio.worker_orchestrator import (
    AudioOrchestrationRequest,
    AudioOrchestrationResponse,
    align_chunks_with_speakers,
    build_signal_metrics_metadata,
    orchestrate_audio_workers,
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _write_wav(path: Path, duration_sec: float = 2.0, sr: int = 16000) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(b"\x00\x00" * int(duration_sec * sr))
    return _sha256_file(path)


def _make_req(audio: Path, sha: str, **overrides) -> AudioOrchestrationRequest:
    base = {
        "analysis_id": "an-1",
        "case_id": "case-1",
        "evidence_id": "ev-1",
        "working_copy_path": str(audio),
        "working_copy_root": str(audio.parent),
        "expected_audio_sha256": sha,
        "duration_sec": 22.0,
        "language_hint": "ta",
        "ast_threshold": 0.35,
    }
    base.update(overrides)
    return AudioOrchestrationRequest.model_validate(base)


def _ok_resp(wreq: AudioWorkerRequest) -> AudioWorkerResponse:
    if wreq.worker_type == "whisper":
        results = {
            "detected_language": "ta",
            "language_determination_method": "configured_hint",
            "language_probability": None,
            "audio_duration_sec": 22.0,
            "chunk_duration_sec": 30.0,
            "timestamp_precision": "chunk_level_30s",
            "timestamp_generation_method": "sequential_fixed_window_chunking",
            "full_transcript": "test transcript",
            "segments": [{"start_sec": 0.0, "end_sec": 22.0, "text": "test transcript"}],
        }
        prov = "fine_tuned"
    elif wreq.worker_type == "community1":
        results = {
            "audio_duration_sec": 22.0,
            "speaker_count": 2,
            "anonymous_speakers": ["SPEAKER_00", "SPEAKER_01"],
            "segments": [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 10.0, "duration_sec": 10.0},
                {"speaker": "SPEAKER_01", "start_sec": 8.0, "end_sec": 20.0, "duration_sec": 12.0},
            ],
            "exclusive_segments": [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 9.0, "duration_sec": 9.0},
                {"speaker": "SPEAKER_01", "start_sec": 9.0, "end_sec": 20.0, "duration_sec": 11.0},
            ],
            "overlaps": [{"start_sec": 8.0, "end_sec": 10.0, "duration_sec": 2.0}],
            "total_speech_duration_sec": 20.0,
            "total_overlap_duration_sec": 2.0,
            "timestamp_precision": "frame_level_pyannote_segmentation",
            "diarization_method": "pyannote_community_1_vbx_safetensors_only",
            "model_id": "pyannote/speaker-diarization-community-1",
            "model_revision": "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
            "max_supported_duration_sec": 300.0,
        }
        prov = "pretrained"
    else:
        results = {
            "threshold": 0.35,
            "audio_duration_sec": 22.0,
            "window_duration_sec": 10.0,
            "timestamp_precision": "analysis_window_10s",
            "events": [{"label": "vehicle_sound", "score": 0.8, "class_id": 4}],
            "windows": [],
        }
        prov = "fine_tuned"
    return AudioWorkerResponse(
        job_id=wreq.job_id,
        case_id=wreq.case_id,
        evidence_id=wreq.evidence_id,
        worker_type=wreq.worker_type,
        input_audio_sha256=wreq.audio_sha256,
        status="COMPLETED",
        model_provenance=prov,
        model_revision="rev123",
        checkpoint_integrity_status="verified",
        execution_ms=10.0,
        results=results,
    )


def _fail_resp(wreq: AudioWorkerRequest, status: str, code: str) -> AudioWorkerResponse:
    return AudioWorkerResponse(
        job_id=wreq.job_id,
        case_id=wreq.case_id,
        evidence_id=wreq.evidence_id,
        worker_type=wreq.worker_type,
        input_audio_sha256=wreq.audio_sha256,
        status=status,  # type: ignore[arg-type]
        execution_ms=5.0,
        results=None,
        failure_code=code,
        failure_message=f"Mocked {code}",
    )


@pytest.mark.asyncio
async def test_all_three_complete_sequential_order_and_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)
    seen: List[AudioWorkerRequest] = []

    async def invoker(wreq: AudioWorkerRequest, **_kw):
        seen.append(wreq)
        return _ok_resp(wreq)

    res = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=invoker)
    assert isinstance(res, AudioOrchestrationResponse)
    assert res.status == "COMPLETED"
    assert res.integrity_verified is True
    assert [r.worker_type for r in seen] == ["whisper", "community1", "ast"]
    assert len({r.job_id for r in seen}) == 3
    assert all(r.case_id == "case-1" and r.evidence_id == "ev-1" and r.audio_sha256 == sha for r in seen)
    assert res.aligned_transcript_chunks[0].speaker_attribution == "ambiguous_chunk_level"
    assert "embeddings" not in (res.workers["community1"].results or {})
    meta = build_signal_metrics_metadata(res)
    assert meta["schema_version"] == "audio_orchestration.v1"


@pytest.mark.asyncio
async def test_partial_and_total_failures(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)

    # 1 fails -> PARTIAL
    async def one_fail(wreq: AudioWorkerRequest, **_kw):
        return _fail_resp(wreq, "FAILED", "MODEL_LOAD_FAILED") if wreq.worker_type == "ast" else _ok_resp(wreq)

    r1 = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=one_fail)
    assert r1.status == "PARTIAL"
    assert r1.failure_codes["ast"] == "MODEL_LOAD_FAILED"

    # All fail -> FAILED
    async def all_fail(wreq: AudioWorkerRequest, **_kw):
        return _fail_resp(wreq, "UNAVAILABLE", "RUNTIME_EXECUTABLE_MISSING")

    r2 = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=all_fail)
    assert r2.status == "FAILED"
    assert r2.workers["whisper"].status == "UNAVAILABLE"


@pytest.mark.asyncio
async def test_community1_duration_cap_continues_whisper_and_ast(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "long.wav"
    sha = _write_wav(audio)
    called: List[str] = []

    async def invoker(wreq: AudioWorkerRequest, **_kw):
        called.append(wreq.worker_type)
        return _ok_resp(wreq)

    res = await orchestrate_audio_workers(_make_req(audio, sha, duration_sec=600.0), worker_invoker=invoker)
    assert called == ["whisper", "ast"]
    assert res.status == "PARTIAL"
    assert res.workers["community1"].status == "RESOURCE_LIMIT"
    assert res.workers["community1"].failure_code == "DURATION_EXCEEDS_WORKER_LIMIT"
    assert res.aligned_transcript_chunks[0].speaker_attribution == "unattributed"


@pytest.mark.asyncio
async def test_evidence_integrity_mismatch_pre_during_post_halts_and_withholds(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)

    # Pre-execution mismatch
    r_pre = await orchestrate_audio_workers(_make_req(audio, "0" * 64), worker_invoker=lambda *_a, **_k: None)  # type: ignore[arg-type]
    assert r_pre.status == "FAILED"
    assert r_pre.integrity_verified is False
    assert r_pre.integrity_failure_code == "AUDIO_SHA256_MISMATCH"

    # During-execution mismatch on 2nd worker -> halts 3rd and withholds whisper results
    called: List[str] = []

    async def tamper_during(wreq: AudioWorkerRequest, **_kw):
        called.append(wreq.worker_type)
        if wreq.worker_type == "community1":
            return _fail_resp(wreq, "FAILED", "INPUT_MODIFIED_DURING_EXECUTION")
        return _ok_resp(wreq)

    r_dur = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=tamper_during)
    assert called == ["whisper", "community1"]
    assert r_dur.status == "FAILED"
    assert r_dur.integrity_verified is False
    assert r_dur.workers["whisper"].results is None
    assert r_dur.aligned_transcript_chunks == []

    # Post-execution mismatch
    async def tamper_after(wreq: AudioWorkerRequest, **_kw):
        if wreq.worker_type == "ast":
            audio.write_bytes(b"TAMPERED")
        return _ok_resp(wreq)

    r_post = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=tamper_after)
    assert r_post.status == "FAILED"
    assert r_post.integrity_verified is False
    assert r_post.integrity_failure_code == "AUDIO_SHA256_MISMATCH_POST"
    assert all(w.results is None for w in r_post.workers.values())


@pytest.mark.asyncio
async def test_checkpoint_integrity_failure_isolates_affected_worker(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)

    async def invoker(wreq: AudioWorkerRequest, **_kw):
        if wreq.worker_type == "whisper":
            return _fail_resp(wreq, "FAILED", "MODEL_WEIGHT_HASH_MISMATCH")
        return _ok_resp(wreq)

    res = await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=invoker)
    assert res.status == "PARTIAL"
    assert res.integrity_verified is True
    assert res.workers["whisper"].results is None
    assert res.workers["ast"].status == "COMPLETED"
    assert res.workers["community1"].status == "COMPLETED"


@pytest.mark.asyncio
async def test_cancellation_and_concurrency_and_lock_release(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)

    # Pre-cancelled
    ev = threading.Event()
    ev.set()
    r_c = await orchestrate_audio_workers(_make_req(audio, sha), cancel_event=ev)
    assert r_c.status == "CANCELLED"

    # Concurrent -> second times out waiting for lock
    async def slow(wreq: AudioWorkerRequest, **_kw):
        await asyncio.sleep(0.2)
        return _ok_resp(wreq)

    t1 = asyncio.create_task(orchestrate_audio_workers(_make_req(audio, sha, queue_wait_sec=0.1), worker_invoker=slow))
    await asyncio.sleep(0.05)
    t2 = asyncio.create_task(orchestrate_audio_workers(_make_req(audio, sha, queue_wait_sec=0.05), worker_invoker=slow))
    r1, r2 = await asyncio.gather(t1, t2)
    assert sorted([r1.status, r2.status]) == ["COMPLETED", "FAILED"]
    assert "ORCHESTRATOR_BUSY" in (r1.failure_codes.get("orchestration"), r2.failure_codes.get("orchestration"))

    # Exception releases lock
    async def boom(_wreq: AudioWorkerRequest, **_kw):
        raise RuntimeError("unexpected")

    with pytest.raises(RuntimeError):
        await orchestrate_audio_workers(_make_req(audio, sha), worker_invoker=boom)

    async def ok(wreq: AudioWorkerRequest, **_kw):
        return _ok_resp(wreq)

    r_after = await orchestrate_audio_workers(_make_req(audio, sha, queue_wait_sec=0.2), worker_invoker=ok)
    assert r_after.status == "COMPLETED"


@pytest.mark.asyncio
async def test_integration_disabled_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", False)
    audio = tmp_path / "sample.wav"
    sha = _write_wav(audio)
    res = await orchestrate_audio_workers(_make_req(audio, sha))
    assert res.status == "FAILED"
    assert res.failure_codes["orchestration"] == "INTEGRATION_DISABLED"


def test_alignment_single_ambiguous_unattributed_and_no_double_count():
    chunks = [{"start_sec": 0.0, "end_sec": 30.0, "text": "hello"}]
    # Single speaker with overlapping self-intervals -> union = 6.0 (not 8.0)
    single = align_chunks_with_speakers(
        chunks,
        [
            {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 4.0},
            {"speaker": "SPEAKER_00", "start_sec": 2.0, "end_sec": 6.0},
        ],
    )
    assert single[0].speaker_attribution == "single_candidate_chunk_level"
    assert single[0].candidate_speakers[0].overlap_duration_sec == 6.0

    # Two speakers -> ambiguous_chunk_level
    ambig = align_chunks_with_speakers(
        chunks,
        [
            {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 10.0},
            {"speaker": "SPEAKER_01", "start_sec": 8.0, "end_sec": 20.0},
        ],
    )
    assert ambig[0].speaker_attribution == "ambiguous_chunk_level"
    assert len(ambig[0].candidate_speakers) == 2

    # Missing diarization -> unattributed
    unattr = align_chunks_with_speakers(chunks, None)
    assert unattr[0].speaker_attribution == "unattributed"
