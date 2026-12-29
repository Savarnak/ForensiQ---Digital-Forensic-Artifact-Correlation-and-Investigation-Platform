"""
M8C.6F.5C — Isolated unit tests for result mapping, pipeline subprocess
integration flag behavior, and cancellation-safe job-lock acquisition.

Zero real AI models, zero production DB/S3/network calls.
"""
from __future__ import annotations

import asyncio
import hashlib
import threading
import wave
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.audio.result_mapper import map_orchestration_to_pipeline_fields
from app.services.audio.worker_orchestrator import (
    AlignedTranscriptChunk,
    AudioOrchestrationRequest,
    AudioOrchestrationResponse,
    CandidateSpeakerInterval,
    WorkerOutcomeSummary,
    _PROCESS_LOCAL_JOB_LOCK,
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


def _make_orch_response(status: str = "COMPLETED", integrity_verified: bool = True) -> AudioOrchestrationResponse:
    return AudioOrchestrationResponse(
        analysis_id="an-1",
        case_id="case-1",
        evidence_id="ev-1",
        input_audio_sha256="A" * 64,
        status=status,  # type: ignore[arg-type]
        integrity_verified=integrity_verified,
        integrity_failure_code=None if integrity_verified else "AUDIO_SHA256_MISMATCH",
        integrity_failure_message=None if integrity_verified else "hash mismatch",
        total_execution_ms=100.0,
        workers={
            "whisper": WorkerOutcomeSummary(
                worker_type="whisper",
                job_id="an-1:whisper:1",
                status="COMPLETED",
                model_id="openai/whisper-small",
                model_revision="B5FFEBB587B6",
                model_provenance="fine_tuned",
                checkpoint_integrity_status="verified",
                execution_ms=40.0,
                results={
                    "detected_language": "ta",
                    "language_determination_method": "configured_hint",
                    "language_probability": None,
                    "audio_duration_sec": 22.0,
                    "chunk_duration_sec": 30.0,
                    "timestamp_precision": "chunk_level_30s",
                    "timestamp_generation_method": "sequential_fixed_window_chunking",
                    "full_transcript": "hello world",
                    "segments": [{"start_sec": 0.0, "end_sec": 22.0, "text": "hello world"}],
                },
                warnings=["w-warn"],
            ),
            "community1": WorkerOutcomeSummary(
                worker_type="community1",
                job_id="an-1:community1:1",
                status="COMPLETED",
                model_id="pyannote/speaker-diarization-community-1",
                model_revision="3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
                model_provenance="pretrained",
                checkpoint_integrity_status="verified",
                execution_ms=45.0,
                results={
                    "speaker_count": 2,
                    "anonymous_speakers": ["SPEAKER_00", "SPEAKER_01"],
                    "segments": [{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 10.0, "duration_sec": 10.0}],
                    "exclusive_segments": [{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 10.0, "duration_sec": 10.0}],
                    "overlaps": [{"start_sec": 4.0, "end_sec": 5.0, "duration_sec": 1.0}],
                    "total_speech_duration_sec": 10.0,
                    "total_overlap_duration_sec": 1.0,
                },
            ),
            "ast": WorkerOutcomeSummary(
                worker_type="ast",
                job_id="an-1:ast:1",
                status="COMPLETED",
                model_id="MIT/ast-finetuned-audioset-10-10-0.4593",
                model_revision="9EF3AF58BF4A",
                model_provenance="fine_tuned",
                checkpoint_integrity_status="verified",
                execution_ms=15.0,
                results={
                    "threshold": 0.35,
                    "events": [{"label": "vehicle_sound", "score": 0.77, "class_id": 4}],
                    "windows": [
                        {
                            "window_index": 0,
                            "start_sec": 0.0,
                            "end_sec": 10.0,
                            "scores": {"vehicle_sound": 0.77},
                            "detected_events": [{"label": "vehicle_sound", "score": 0.77, "class_id": 4}],
                            "threshold": 0.35,
                        }
                    ],
                },
            ),
        },
        aligned_transcript_chunks=[
            AlignedTranscriptChunk(
                start_sec=0.0,
                end_sec=22.0,
                text="hello world",
                speaker_attribution="ambiguous_chunk_level",
                candidate_speakers=[
                    CandidateSpeakerInterval(
                        speaker="SPEAKER_00",
                        overlap_duration_sec=10.0,
                        intersections=[{"start_sec": 0.0, "end_sec": 10.0}],
                    ),
                    CandidateSpeakerInterval(
                        speaker="SPEAKER_01",
                        overlap_duration_sec=5.0,
                        intersections=[{"start_sec": 5.0, "end_sec": 10.0}],
                    ),
                ],
            )
        ],
    )


def test_mapper_preserves_all_metadata_and_existing_signal_metrics():
    existing = {"rms_dbfs": -18.2, "peak": 0.75}
    mapped = map_orchestration_to_pipeline_fields(_make_orch_response("COMPLETED", True), existing)

    assert mapped["status"] == "COMPLETED"
    assert mapped["signal_metrics"]["rms_dbfs"] == -18.2
    assert mapped["signal_metrics"]["peak"] == 0.75
    assert mapped["signal_metrics"]["audio_worker_analysis"]["schema_version"] == "audio_orchestration.v1"
    assert mapped["asr_status"] == "COMPLETED"
    assert mapped["full_transcript"] == "hello world"
    assert mapped["transcript_segments"][0]["speaker_attribution"] == "ambiguous_chunk_level"
    assert mapped["speaker_count"] == 2
    assert mapped["speaker_embeddings"] == {}
    assert mapped["audio_events"] == [{"label": "vehicle_sound", "score": 0.77, "class_id": 4}]
    assert mapped["can_extract_entities"] is True
    assert mapped["can_create_findings"] is True


def test_mapper_invalidates_everything_on_integrity_failure():
    mapped = map_orchestration_to_pipeline_fields(_make_orch_response("FAILED", False), {"rms_dbfs": -20.0})
    assert mapped["status"] == "FAILED"
    assert mapped["integrity_verified"] is False
    assert mapped["full_transcript"] == ""
    assert mapped["transcript_segments"] == []
    assert mapped["speaker_segments"] == []
    assert mapped["audio_events"] == []
    assert mapped["speaker_count"] is None
    assert mapped["can_extract_entities"] is False
    assert mapped["can_create_findings"] is False


def test_mapper_maps_cancelled_to_db_failed_with_metadata():
    mapped = map_orchestration_to_pipeline_fields(_make_orch_response("CANCELLED", True))
    assert mapped["status"] == "FAILED"
    assert mapped["signal_metrics"]["audio_worker_analysis"]["cancellation_mapped_to_db_status"] == "FAILED"
    assert mapped["can_create_findings"] is False


def test_default_config_keeps_integration_disabled():
    assert settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED is False


@pytest.mark.asyncio
async def test_cancellation_while_waiting_for_job_lock_never_leaks_semaphore(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    req = AudioOrchestrationRequest(
        analysis_id="an-c",
        case_id="case-c",
        evidence_id="ev-c",
        working_copy_path=str(audio),
        working_copy_root=str(tmp_path),
        expected_audio_sha256=sha,
        duration_sec=5.0,
        queue_wait_sec=2.0,
    )

    # Hold the lock to force the waiter to spin in _acquire_job_lock_cancellable
    assert _PROCESS_LOCAL_JOB_LOCK.acquire(blocking=False)
    try:
        task = asyncio.create_task(orchestrate_audio_workers(req))
        await asyncio.sleep(0.08)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        _PROCESS_LOCAL_JOB_LOCK.release()

    # Semaphore MUST still be acquirable cleanly (not leaked)
    assert _PROCESS_LOCAL_JOB_LOCK.acquire(blocking=False)
    _PROCESS_LOCAL_JOB_LOCK.release()
