"""
M8C.7A — Isolated unit tests for Audio Forensic Observation Normalization.

Covers every required scenario using pure synthetic objects and disposable
in-memory SQLite. ZERO Neon/S3 connections, ZERO ML model loads, ZERO writes
to any repository database.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.user import User, UserRole
from app.services.audio.observation_adapter import AudioObservationAdapter
from app.services.audio.observation_schema import (
    AudioForensicObservation,
    AudioRecordingTimeAnchor,
    deterministic_audio_observation_id,
)

SHA_A = "A" * 64
SHA_B = "B" * 64


def _make_evidence(
    *,
    ev_id: str = "ev-001",
    case_id: str = "case-001",
    file_name: str = "call_sample.wav",
    file_path: str = "cases/case-001/audio/call_sample.wav",
    file_type: str = "AUDIO",
    hash_sha256: str | None = SHA_A,
    extracted_metadata: dict | None = None,
):
    return SimpleNamespace(
        id=ev_id,
        case_id=case_id,
        file_name=file_name,
        file_path=file_path,
        file_type=file_type,
        hash_sha256=hash_sha256,
        uploaded_at=datetime(2026, 12, 30, 10, 0, 0),
        extracted_metadata=extracted_metadata or {},
    )


def _full_worker_meta() -> dict:
    return {
        "audio_worker_analysis": {
            "schema_version": "audio_orchestration.v1",
            "analysis_id": "an-001",
            "status": "COMPLETED",
            "workers": {
                "whisper": {
                    "worker_type": "whisper",
                    "status": "COMPLETED",
                    "model_id": "models/asr/checkpoints/latest",
                    "model_revision": "rev-whisper-fp32",
                    "model_provenance": "fine_tuned",
                    "results": {
                        "detected_language": "en",
                        "timestamp_precision": "chunk_level_30s",
                    },
                },
                "community1": {
                    "worker_type": "community1",
                    "status": "COMPLETED",
                    "model_id": "pyannote/speaker-diarization-community-1",
                    "model_revision": "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
                    "model_provenance": "pretrained",
                    "results": {
                        "timestamp_precision": "segment_level",
                        "segments": [
                            {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 4.0, "duration_sec": 4.0},
                            {"speaker": "SPEAKER_01", "start_sec": 3.0, "end_sec": 7.5, "duration_sec": 4.5},
                        ],
                        "exclusive_segments": [
                            {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 3.0, "duration_sec": 3.0},
                            {"speaker": "SPEAKER_01", "start_sec": 3.0, "end_sec": 7.5, "duration_sec": 4.5},
                        ],
                        "overlaps": [
                            {"start_sec": 3.0, "end_sec": 4.0, "duration_sec": 1.0},
                        ],
                    },
                },
                "ast": {
                    "worker_type": "ast",
                    "status": "COMPLETED",
                    "model_id": "models/audio_classification/checkpoints/latest",
                    "model_revision": "rev-ast-01",
                    "model_provenance": "fine_tuned",
                    "results": {
                        "threshold": 0.35,
                        "timestamp_precision": "window_level",
                        "windows": [
                            {
                                "window_index": 0,
                                "start_sec": 0.0,
                                "end_sec": 5.0,
                                "threshold": 0.35,
                                "scores": {"alarm_or_siren_pattern": 0.62, "speech": 0.21},
                                "detected_events": [
                                    {"label": "alarm_or_siren_pattern", "score": 0.62, "class_id": 2}
                                ],
                            },
                            {
                                "window_index": 1,
                                "start_sec": 5.0,
                                "end_sec": 10.0,
                                "threshold": 0.35,
                                "scores": {"other_or_unclassified_sound": 0.48},
                                "detected_events": [
                                    {"label": "other_or_unclassified_sound", "score": 0.48, "class_id": 9}
                                ],
                            },
                        ],
                    },
                },
            },
            "aligned_transcript_chunks": [
                {
                    "start_sec": 0.0,
                    "end_sec": 5.0,
                    "text": "Synthetic chunk one.",
                    "speaker_attribution": "ambiguous_chunk_level",
                    "candidate_speakers": [
                        {"speaker": "SPEAKER_00", "overlap_duration_sec": 4.0},
                        {"speaker": "SPEAKER_01", "overlap_duration_sec": 2.0},
                    ],
                },
                {
                    "start_sec": 5.0,
                    "end_sec": 10.0,
                    "text": "Synthetic chunk two.",
                    "speaker_attribution": "single_candidate_chunk_level",
                    "candidate_speakers": [{"speaker": "SPEAKER_01", "overlap_duration_sec": 2.5}],
                },
            ],
        }
    }


def _make_analysis(
    *,
    an_id: str = "an-001",
    ev_id: str = "ev-001",
    case_id: str = "case-001",
    status: str = "COMPLETED",
    asr_status: str = "COMPLETED",
    diar_status: str = "COMPLETED",
    event_status: str = "COMPLETED",
    duration_sec: float | None = 10.0,
    sha256_hash: str | None = SHA_A,
    sha256_verified: bool = True,
    signal_metrics: dict | None = None,
    transcript_segments: list | None = None,
    full_transcript: str = "Synthetic chunk one. Synthetic chunk two.",
    speaker_segments: list | None = None,
    audio_events: list | None = None,
    asr_model_name: str | None = "models/asr/checkpoints/latest",
    asr_model_version: str | None = "rev-whisper-fp32",
    diar_model_name: str | None = "pyannote/speaker-diarization-community-1",
    diar_model_version: str | None = "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
    event_model_name: str | None = "models/audio_classification/checkpoints/latest",
    event_model_version: str | None = "rev-ast-01",
):
    return SimpleNamespace(
        id=an_id,
        evidence_id=ev_id,
        case_id=case_id,
        status=status,
        duration_sec=duration_sec,
        sha256_hash=sha256_hash,
        sha256_verified=sha256_verified,
        signal_metrics=signal_metrics if signal_metrics is not None else _full_worker_meta(),
        detected_language="en",
        language_probability=0.97,
        full_transcript=full_transcript,
        transcript_segments=transcript_segments or [],
        asr_status=asr_status,
        asr_model_name=asr_model_name,
        asr_model_version=asr_model_version,
        diarization_status=diar_status,
        diarization_model_name=diar_model_name,
        diarization_model_version=diar_model_version,
        speaker_segments=speaker_segments or [],
        speaker_embeddings={"SPEAKER_00": [0.1, 0.2]},  # Must NEVER leak!
        event_status=event_status,
        event_model_name=event_model_name,
        event_model_version=event_model_version,
        audio_events=audio_events or [],
        created_at=datetime(2026, 12, 30, 11, 0, 0),
    )


def test_completed_all_three_modalities_and_normalized_event_adaptation():
    ev = _make_evidence()
    an = _make_analysis()
    corr = SimpleNamespace(
        id="corr-001",
        case_id="case-001",
        analysis_id="an-001",
        source_evidence_id="ev-001",
        target_evidence_id="ev-002",
        correlation_method="ENTITY_OVERLAP",
        verification_status="PENDING_REVIEW",
        confidence=0.65,
        summary="Potential overlap",
        relevant_timestamps=[],
    )

    bundle = AudioObservationAdapter.project_analysis(
        analysis=an,
        evidence=ev,
        source_finding_id="find-001",
        correlations=[corr],
    )

    assert bundle.is_complete is True
    assert bundle.legacy_provenance is False
    assert bundle.missing_modalities == []
    assert bundle.integrity_status == "VERIFIED"
    assert bundle.source_finding_id == "find-001"

    types = [o.observation_type for o in bundle.observations]
    assert types.count("AUDIO_TRANSCRIPT_CHUNK") == 2
    assert types.count("AUDIO_SPEAKER_SEGMENT") == 2
    assert types.count("AUDIO_ACOUSTIC_EVENT") == 2

    # Machine-generated observations are NEVER marked verified facts
    for obs in bundle.observations:
        assert obs.observation_provenance == "MACHINE_GENERATED"
        assert obs.verification_status == "MACHINE_GENERATED_UNVERIFIED"
        assert obs.absolute_start_timestamp is None
        assert obs.timestamp_reliability == "UNKNOWN_ABSOLUTE"
        assert "speaker_embeddings" not in obs.metadata
        nfe = obs.to_normalized_forensic_event(source_filename=ev.file_name)
        assert nfe.event_id == obs.observation_id
        assert nfe.verification_status == "MACHINE_GENERATED_UNVERIFIED"
        assert nfe.is_timestamp_ambiguous is True

    # Overlapping speaker segments detected
    diar_obs = [o for o in bundle.observations if o.observation_type == "AUDIO_SPEAKER_SEGMENT"]
    assert all(o.is_overlap is True for o in diar_obs)
    assert all(o.segment_representation == "REGULAR" for o in diar_obs)
    assert all(o.counts_as_independent_evidence is True for o in diar_obs)

    # AST event score explicitly uncalibrated
    ast_obs = [o for o in bundle.observations if o.observation_type == "AUDIO_ACOUSTIC_EVENT"]
    assert ast_obs[0].event_label == "alarm_or_siren_pattern"
    assert ast_obs[0].score_is_calibrated_confidence is False
    assert ast_obs[0].classification_threshold == 0.35

    # Correlations preserved without promotion
    assert len(bundle.correlation_references) == 1
    assert bundle.correlation_references[0].verification_status == "PENDING_REVIEW"
    assert bundle.correlation_references[0].promoted_to_verified_relationship is False


def test_single_modality_analyses():
    ev = _make_evidence()

    w_bundle = AudioObservationAdapter.project_analysis(
        analysis=_make_analysis(diar_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL"),
        evidence=ev,
    )
    assert {o.observation_type for o in w_bundle.observations} == {"AUDIO_TRANSCRIPT_CHUNK"}
    assert set(w_bundle.missing_modalities) == {"community1", "ast"}

    a_bundle = AudioObservationAdapter.project_analysis(
        analysis=_make_analysis(asr_status="NOT_RUN", diar_status="NOT_RUN", status="PARTIAL"),
        evidence=ev,
    )
    assert {o.observation_type for o in a_bundle.observations} == {"AUDIO_ACOUSTIC_EVENT"}
    assert set(a_bundle.missing_modalities) == {"whisper", "community1"}

    d_bundle = AudioObservationAdapter.project_analysis(
        analysis=_make_analysis(asr_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL"),
        evidence=ev,
    )
    assert {o.observation_type for o in d_bundle.observations} == {"AUDIO_SPEAKER_SEGMENT"}
    assert set(d_bundle.missing_modalities) == {"whisper", "ast"}


def test_regular_vs_exclusive_diarization_not_double_counted():
    ev = _make_evidence()
    an = _make_analysis(asr_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL")

    bundle = AudioObservationAdapter.project_analysis(
        analysis=an,
        evidence=ev,
        include_exclusive_diarization=True,
    )
    reg = [o for o in bundle.observations if o.segment_representation == "REGULAR"]
    excl = [o for o in bundle.observations if o.segment_representation == "EXCLUSIVE"]
    assert len(reg) == 2
    assert len(excl) == 2
    assert all(o.counts_as_independent_evidence is True for o in reg)
    assert all(o.counts_as_independent_evidence is False for o in excl)


def test_failed_analysis_produces_no_observations():
    ev = _make_evidence()
    an = _make_analysis(status="FAILED", asr_status="FAILED", diar_status="FAILED", event_status="FAILED")
    bundle = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    assert bundle.observations == []
    assert bundle.is_complete is False
    assert any("Failed audio analysis" in w for w in bundle.warnings)


def test_empty_transcript_chunk_excluded():
    ev = _make_evidence()
    meta = _full_worker_meta()
    meta["audio_worker_analysis"]["aligned_transcript_chunks"] = [
        {"start_sec": 0.0, "end_sec": 5.0, "text": "   "},
        {"start_sec": 5.0, "end_sec": 10.0, "text": "Non-empty chunk."},
    ]
    an = _make_analysis(signal_metrics=meta, diar_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL")
    bundle = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    assert len(bundle.observations) == 1
    assert bundle.observations[0].transcript_text == "Non-empty chunk."
    assert any(e["reason"] == "EMPTY_TRANSCRIPT_CHUNK" for e in bundle.excluded_items)


def test_verified_recording_time_anchor_and_forbidden_sources():
    from app.services.audio.observation_schema import AudioRecordingTimeAnchor

    # Metadata-only recording_time_anchor MUST NOT auto-promote to VERIFIED_ABSOLUTE
    ev_meta = _make_evidence(
        extracted_metadata={
            "recording_time_anchor": {
                "recording_start_utc": "2026-12-30T08:00:00Z",
                "source": "VERIFIED_CONTAINER_BWF_HEADER",
                "verified": True,
            }
        }
    )
    an = _make_analysis(diar_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL")
    b_untrusted = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev_meta)
    assert b_untrusted.observations[0].timestamp_reliability == "UNKNOWN_ABSOLUTE"
    assert b_untrusted.observations[0].absolute_start_timestamp is None

    # Only an explicit out-of-band server-trusted anchor produces VERIFIED_ABSOLUTE
    anchor = AudioRecordingTimeAnchor(
        recording_start_utc="2026-12-30T08:00:00Z",
        source="VERIFIED_CONTAINER_BWF_HEADER",
        verified=True,
    )
    bundle = AudioObservationAdapter.project_analysis(
        analysis=an, evidence=_make_evidence(), recording_anchor=anchor
    )
    first = bundle.observations[0]
    assert first.timestamp_reliability == "VERIFIED_ABSOLUTE"
    assert first.absolute_start_timestamp == "2026-12-30T08:00:00Z"
    assert first.absolute_end_timestamp == "2026-12-30T08:00:05Z"

    # Reject forbidden sources (upload_time, created_at, mtime) and naive timestamps
    for bad_src in ("upload_time", "analysis_created_at", "file_mtime", "unknown"):
        with pytest.raises(ValidationError):
            AudioRecordingTimeAnchor(
                recording_start_utc="2026-12-30T08:00:00Z",
                source=bad_src,
                verified=True,
            )
    with pytest.raises(ValidationError):
        AudioRecordingTimeAnchor(
            recording_start_utc="2026-12-30T08:00:00",  # naive
            source="VERIFIED_CONTAINER_BWF_HEADER",
            verified=True,
        )


def test_malformed_and_out_of_range_offsets_excluded_without_repair():
    ev = _make_evidence()
    meta = _full_worker_meta()
    meta["audio_worker_analysis"]["aligned_transcript_chunks"] = [
        {"start_sec": -1.0, "end_sec": 2.0, "text": "neg"},
        {"start_sec": 5.0, "end_sec": 2.0, "text": "reversed"},
        {"start_sec": 8.0, "end_sec": 12.0, "text": "too_long"},
        {"start_sec": math.nan, "end_sec": 3.0, "text": "nan"},
        {"start_sec": None, "end_sec": 3.0, "text": "missing"},
        {"start_sec": 1.0, "end_sec": 3.0, "text": "valid"},
    ]
    an = _make_analysis(signal_metrics=meta, diar_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL")
    bundle = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    assert len(bundle.observations) == 1
    assert bundle.observations[0].transcript_text == "valid"
    reasons = {e["reason"] for e in bundle.excluded_items}
    assert reasons == {
        "NEGATIVE_OFFSET",
        "END_BEFORE_START",
        "EXCEEDS_AUDIO_DURATION",
        "NON_FINITE_OFFSET",
        "MISSING_OFFSET",
    }


def test_legacy_missing_provenance_qualified_not_invented():
    ev = _make_evidence()
    an = _make_analysis(
        signal_metrics={},  # Missing audio_worker_analysis
        asr_model_name=None,
        asr_model_version=None,
        event_model_name=None,
        event_model_version=None,
        transcript_segments=[{"start_sec": 0.0, "end_sec": 4.0, "text": "Legacy chunk."}],
        diar_status="NOT_RUN",
        event_status="COMPLETED",
        audio_events=[{"label": "glass_breaking_pattern", "start_sec": 1.0, "end_sec": 2.0, "confidence": 0.71}],
    )
    bundle = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    assert bundle.legacy_provenance is True
    assert len(bundle.observations) == 2
    for obs in bundle.observations:
        assert obs.verification_status == "LEGACY_UNVERIFIED"
        assert obs.source_model is None
        assert obs.source_model_revision is None


def test_integrity_hash_mismatch_and_access_controls():
    an = _make_analysis(sha256_hash=SHA_B)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        AudioObservationAdapter.project_analysis(analysis=an, evidence=_make_evidence(hash_sha256=SHA_A))

    # Case-insensitive SHA-256 match succeeds (verified intact when sha256_verified=True)
    b_case = AudioObservationAdapter.project_analysis(
        analysis=_make_analysis(sha256_hash=SHA_A.upper(), sha256_verified=True),
        evidence=_make_evidence(hash_sha256=SHA_A.lower()),
    )
    assert b_case.integrity_status == "VERIFIED"

    # Cross-case mismatch
    with pytest.raises(HTTPException) as exc:
        AudioObservationAdapter.project_analysis(
            analysis=_make_analysis(case_id="case-other"),
            evidence=_make_evidence(case_id="case-001"),
        )
    assert exc.value.status_code == 403

    # Restricted local-only
    with pytest.raises(HTTPException) as exc:
        AudioObservationAdapter.project_analysis(
            analysis=_make_analysis(),
            evidence=_make_evidence(extracted_metadata={"storage_policy": "RESTRICTED_LOCAL_ONLY"}),
        )
    assert exc.value.status_code == 403

    # Metadata-only
    with pytest.raises(HTTPException) as exc:
        AudioObservationAdapter.project_analysis(
            analysis=_make_analysis(),
            evidence=_make_evidence(file_path="metadata-only://audio/sample.wav"),
        )
    assert exc.value.status_code == 403


def test_deterministic_observation_ids_across_repeated_projections():
    ev = _make_evidence()
    an = _make_analysis()
    b1 = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    b2 = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev)
    ids1 = [o.observation_id for o in b1.observations]
    ids2 = [o.observation_id for o in b2.observations]
    assert ids1 == ids2
    assert len(ids1) == len(set(ids1))


@pytest.mark.asyncio
async def test_load_and_project_history_selection_and_readonly_sqlite():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with SessionLocal() as db:
        user = User(id="u-1", email="inv@example.com", username="inv", hashed_password="x", role=UserRole.INVESTIGATOR)
        case = Case(id="case-1", case_number="CASE-TEST-001", title="Test", description="D", assigned_investigator_id="u-1", created_by_id="u-1")
        ev = Evidence(
            id="ev-1",
            case_id="case-1",
            file_name="clip.wav",
            file_path="cases/case-1/audio/clip.wav",
            file_type="AUDIO",
            hash_sha256=SHA_A,
            extracted_metadata={},
        )
        an_completed = AudioAnalysis(
            id="an-old-completed",
            evidence_id="ev-1",
            case_id="case-1",
            status="COMPLETED",
            requested_tasks=["transcribe", "diarize", "classify"],
            duration_sec=10.0,
            sha256_hash=SHA_A,
            sha256_verified=True,
            signal_metrics=_full_worker_meta(),
            asr_status="COMPLETED",
            diarization_status="COMPLETED",
            event_status="COMPLETED",
            detected_language="en",
            full_transcript="Synthetic chunk one.",
            created_at=datetime(2026, 12, 30, 9, 0, 0),
        )
        an_newer_failed = AudioAnalysis(
            id="an-new-failed",
            evidence_id="ev-1",
            case_id="case-1",
            status="FAILED",
            requested_tasks=["transcribe"],
            duration_sec=10.0,
            sha256_hash=SHA_A,
            sha256_verified=True,
            signal_metrics={},
            asr_status="FAILED",
            diarization_status="NOT_RUN",
            event_status="NOT_RUN",
            created_at=datetime(2026, 12, 30, 12, 0, 0),
        )
        finding = Finding(
            id="find-1",
            case_id="case-1",
            evidence_id="ev-1",
            tool_name="AudioForensicsPipeline",
            finding_type="AUDIO_ANALYSIS",
            content={"analysis_id": "an-old-completed"},
            confidence=0.85,
            provenance={},
        )
        corr = AudioCorrelation(
            id="corr-1",
            case_id="case-1",
            analysis_id="an-old-completed",
            source_evidence_id="ev-1",
            correlation_method="ENTITY_OVERLAP",
            summary="Overlap",
            confidence=0.6,
            verification_status="PENDING_REVIEW",
        )
        db.add_all([user, case, ev, an_completed, an_newer_failed, finding, corr])
        await db.commit()

        # Default selection MUST prefer latest COMPLETED over newer FAILED
        b_auto = await AudioObservationAdapter.load_and_project_analysis(
            db, case_id="case-1", evidence_id="ev-1", user=user
        )
        assert b_auto.analysis_id == "an-old-completed"
        assert b_auto.selection_policy == "LATEST_COMPLETED"
        assert b_auto.source_finding_id == "find-1"
        assert len(b_auto.observations) == 6
        assert len(b_auto.correlation_references) == 1

        # Explicit analysis_id selects the FAILED attempt
        b_fail = await AudioObservationAdapter.load_and_project_analysis(
            db, case_id="case-1", evidence_id="ev-1", user=user, analysis_id="an-new-failed"
        )
        assert b_fail.analysis_id == "an-new-failed"
        assert b_fail.selection_policy == "EXPLICIT_ANALYSIS_ID"
        assert b_fail.observations == []

        # Verify ZERO new DB rows were created
        assert (await db.execute(select(func.count(AudioAnalysis.id)))).scalar_one() == 2
        assert (await db.execute(select(func.count(Finding.id)))).scalar_one() == 1
        assert (await db.execute(select(func.count(AudioCorrelation.id)))).scalar_one() == 1

    await engine.dispose()
