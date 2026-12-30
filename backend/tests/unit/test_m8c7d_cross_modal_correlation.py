"""
M8C.7D — Isolated synthetic tests for Cross-Modal Evidence Correlation & LangGraph Integration.
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.orchestrator.brain_graph import (
    correlate_findings_node,
    extract_entities_node,
    investigation_graph,
    reconstruct_timeline_node,
)
from app.orchestrator.state import CaseState
from app.services.audio.correlation_engine import correlate_audio_with_case_artifacts
from app.services.audio.entity_mention_extractor import extract_mentions_from_bundle
from app.services.audio.observation_adapter import AudioObservationAdapter
from app.services.audio.observation_schema import AudioRecordingTimeAnchor
from app.services.audio.timeline_projection import project_audio_timelines

SHA_A = "A" * 64
SHA_B = "B" * 64


def _ev(ev_id="ev-audio-1", case_id="case-1", hash_sha256=SHA_A):
    return SimpleNamespace(
        id=ev_id,
        case_id=case_id,
        file_name=f"{ev_id}.wav",
        file_path=f"cases/{case_id}/audio/{ev_id}.wav",
        file_type="AUDIO",
        hash_sha256=hash_sha256,
        uploaded_at=datetime(2026, 12, 30, 8, 0, 0),
        extracted_metadata={},
    )


def _bundle(
    *,
    an_id="an-1",
    ev_id="ev-audio-1",
    case_id="case-1",
    sha=SHA_A,
    text="Email Alice@Example.com, handle @CyberLead, call +91 98765-43210, short 555-1234, IP 10.20.30.40, https://portal.example.org/a, Mr. John Doe in Chennai.",
    correlations=None,
    anchor=None,
):
    an = SimpleNamespace(
        id=an_id,
        evidence_id=ev_id,
        case_id=case_id,
        status="COMPLETED",
        duration_sec=20.0,
        sha256_hash=sha,
        sha256_verified=True,
        detected_language="en",
        language_probability=0.95,
        full_transcript=text,
        transcript_segments=[],
        asr_status="COMPLETED",
        asr_model_name="models/asr/checkpoints/latest",
        asr_model_version="rev-w1",
        diarization_status="COMPLETED",
        diarization_model_name="pyannote/speaker-diarization-community-1",
        diarization_model_version="3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
        speaker_segments=[],
        event_status="COMPLETED",
        event_model_name="models/audio_classification/checkpoints/latest",
        event_model_version="rev-a1",
        audio_events=[],
        created_at=datetime(2026, 12, 30, 9, 0, 0),
        signal_metrics={
            "audio_worker_analysis": {
                "schema_version": "audio_orchestration.v1",
                "analysis_id": an_id,
                "status": "COMPLETED",
                "workers": {
                    "whisper": {
                        "worker_type": "whisper",
                        "status": "COMPLETED",
                        "model_id": "models/asr/checkpoints/latest",
                        "model_revision": "rev-w1",
                        "model_provenance": "fine_tuned",
                        "results": {"detected_language": "en", "timestamp_precision": "chunk_level_30s"},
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
                                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 6.0, "duration_sec": 6.0},
                                {"speaker": "SPEAKER_01", "start_sec": 5.0, "end_sec": 10.0, "duration_sec": 5.0},
                            ],
                            "exclusive_segments": [],
                            "overlaps": [{"start_sec": 5.0, "end_sec": 6.0, "duration_sec": 1.0}],
                        },
                    },
                    "ast": {
                        "worker_type": "ast",
                        "status": "COMPLETED",
                        "model_id": "models/audio_classification/checkpoints/latest",
                        "model_revision": "rev-a1",
                        "model_provenance": "fine_tuned",
                        "results": {
                            "threshold": 0.35,
                            "timestamp_precision": "window_level",
                            "windows": [
                                {
                                    "window_index": 0,
                                    "start_sec": 0.0,
                                    "end_sec": 10.0,
                                    "threshold": 0.35,
                                    "scores": {"alarm_or_siren_pattern": 0.61},
                                    "detected_events": [{"label": "alarm_or_siren_pattern", "score": 0.61, "class_id": 2}],
                                }
                            ],
                        },
                    },
                },
                "aligned_transcript_chunks": [{"start_sec": 0.0, "end_sec": 10.0, "text": text}],
            }
        },
    )
    return AudioObservationAdapter.project_analysis(
        analysis=an,
        evidence=_ev(ev_id=ev_id, case_id=case_id, hash_sha256=sha),
        source_finding_id="find-audio-1",
        correlations=correlations,
        recording_anchor=anchor,
    )


def test_identifier_normalization_heuristic_and_domain_vs_url_isolation():
    b = _bundle()
    mentions = [m.model_dump() for m in extract_mentions_from_bundle(b)]
    existing_entities = [
        {"id": "ent-email", "entity_type": "EMAIL", "identifier": "alice@example.com", "evidence_id": "ev-chat-1"},
        {"id": "ent-handle", "entity_type": "HANDLE", "identifier": "@cyberlead", "evidence_id": "ev-email-1"},
        {"id": "ent-phone", "entity_type": "PHONE", "identifier": "+919876543210", "evidence_id": "ev-cdr-1"},
        {"id": "ent-short-phone", "entity_type": "PHONE", "identifier": "5551234", "evidence_id": "ev-cdr-2"},
        {"id": "ent-ip", "entity_type": "IP_ADDRESS", "identifier": "10.20.30.40", "evidence_id": "ev-log-1"},
        {"id": "ent-url-diff", "entity_type": "URL", "identifier": "https://portal.example.org/other", "evidence_id": "ev-web-1"},
        {"id": "ent-domain-only", "entity_type": "DOMAIN", "identifier": "portal.example.org", "evidence_id": "ev-web-2"},
        {"id": "ent-person", "entity_type": "PERSON", "name": "John Doe", "evidence_id": "ev-doc-1"},
        {"id": "ent-loc", "entity_type": "LOCATION", "name": "Chennai", "evidence_id": "ev-doc-1"},
        {"id": "ent-spk", "entity_type": "PERSON", "name": "SPEAKER_00", "evidence_id": "ev-other-audio"},
    ]
    res = correlate_audio_with_case_artifacts(
        case_id="case-1",
        bundles=[b],
        audio_entity_mentions=mentions,
        existing_entities=existing_entities,
        evidence_items=[
            {"id": "ev-audio-1", "hash_sha256": SHA_A},
            {"id": "ev-chat-1", "hash_sha256": SHA_B},
        ],
    )
    matched_targets = {c.target_entity_or_artifact_ref for c in res.candidate_correlations if c.target_entity_or_artifact_ref}

    assert "ent-email" in matched_targets
    assert "ent-handle" in matched_targets
    assert "ent-phone" in matched_targets
    assert "ent-ip" in matched_targets
    assert "ent-person" in matched_targets
    assert "ent-loc" in matched_targets

    # Negative guards: incomplete phone, different URL, domain!=URL, SPEAKER_00 never matched!
    assert "ent-short-phone" not in matched_targets
    assert "ent-url-diff" not in matched_targets
    assert "ent-domain-only" not in matched_targets
    assert "ent-spk" not in matched_targets

    # Person/location are HEURISTIC_CONTEXTUAL_ASSOCIATION; all have confidence=None & PENDING_REVIEW
    person_c = next(c for c in res.candidate_correlations if c.target_entity_or_artifact_ref == "ent-person")
    assert person_c.correlation_type == "HEURISTIC_CONTEXTUAL_ASSOCIATION"
    assert all(c.confidence is None for c in res.candidate_correlations)
    assert all(c.review_status == "PENDING_REVIEW" for c in res.candidate_correlations)

    # Within-recording overlaps present (chunk<->AST and speaker<->speaker)
    assert any(c.correlation_type == "WITHIN_RECORDING_TEMPORAL_OVERLAP" for c in res.candidate_correlations)


def test_trusted_absolute_temporal_overlap_and_naive_tz_skipped():
    anchor = AudioRecordingTimeAnchor(
        recording_start_utc="2026-12-30T08:00:00Z",
        source="VERIFIED_CONTAINER_BWF_HEADER",
        verified=True,
    )
    b = _bundle(anchor=anchor)
    proj = project_audio_timelines([b], case_id="case-1", trusted_recording_anchors={"ev-audio-1": anchor})
    abs_evs = [e.model_dump() for e in proj.absolute_events]

    res = correlate_audio_with_case_artifacts(
        case_id="case-1",
        bundles=[b],
        audio_absolute_timeline_events=abs_evs,
        existing_timeline_events=[
            {"event_id": "tl-utc-match", "event_timestamp": "2026-12-30T08:00:05Z", "source_evidence_id": "ev-log-1"},
            {"event_id": "tl-naive-skip", "event_timestamp": "2026-12-30T08:00:05", "source_evidence_id": "ev-log-2"},
        ],
    )
    abs_matches = [c for c in res.candidate_correlations if c.correlation_type == "ABSOLUTE_TEMPORAL_OVERLAP"]
    assert len(abs_matches) >= 1
    assert all(c.target_entity_or_artifact_ref == "tl-utc-match" for c in abs_matches)


def test_duplicate_sha_support_summary_and_persisted_correlation_filtering():
    corr_ok = SimpleNamespace(
        id="corr-ok",
        case_id="case-1",
        analysis_id="an-1",
        source_evidence_id="ev-audio-1",
        target_evidence_id="ev-chat-1",
        correlation_method="ENTITY_OVERLAP",
        verification_status="CONFIRMED",
        confidence=0.8,
        summary="Legacy link",
        relevant_timestamps=[],
    )
    corr_bad_target = SimpleNamespace(
        id="corr-bad-tgt",
        case_id="case-1",
        analysis_id="an-1",
        source_evidence_id="ev-audio-1",
        target_evidence_id="ev-NOT-IN-CASE",
        correlation_method="ENTITY_OVERLAP",
        verification_status="PENDING_REVIEW",
        confidence=0.5,
        summary="Bad target",
        relevant_timestamps=[],
    )
    b1 = _bundle(ev_id="ev-audio-1", an_id="an-1", sha=SHA_A, correlations=[corr_ok, corr_bad_target])
    b2 = _bundle(ev_id="ev-audio-2", an_id="an-2", sha=SHA_A)  # Duplicate content!

    res = correlate_audio_with_case_artifacts(
        case_id="case-1",
        bundles=[b1, b2],
        evidence_items=[
            {"id": "ev-audio-1", "hash_sha256": SHA_A},
            {"id": "ev-audio-2", "hash_sha256": SHA_A},
            {"id": "ev-chat-1", "hash_sha256": SHA_B},
        ],
    )
    assert res.support_summary.evidence_record_count >= 2
    assert res.support_summary.unique_evidence_content_count == 2  # SHA_A and SHA_B ONLY!
    persisted = [c for c in res.candidate_correlations if c.correlation_type == "PERSISTED_AUDIO_CORRELATION"]
    assert [c.correlation_id for c in persisted] == ["corr-ok"]
    assert persisted[0].review_status == "CONFIRMED"  # Preserved, never altered
    assert persisted[0].verification_status == "LEGACY_UNVERIFIED"
    assert any(x["reason"] == "TARGET_EVIDENCE_NOT_IN_CASE" for x in res.excluded_items)


@pytest.mark.asyncio
async def test_correlate_node_feature_flag_and_compiled_graph(monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    b = _bundle(an_id="an-graph").model_dump()
    init_state = CaseState(
        case_id="case-1",
        case_number="CASE-CORR-GRAPH",
        investigation_goal="Validate compiled graph cross-modal correlation.",
        evidence_items=[{"id": "ev-audio-1", "hash_sha256": SHA_A}],
        audio_observation_bundles=[b],
        max_iterations=1,
    )
    final_state = await investigation_graph.ainvoke(init_state)
    corrs = final_state["audio_candidate_correlations"]
    assert len(corrs) >= 2  # Within-recording overlaps generated
    assert all(c["review_status"] == "PENDING_REVIEW" for c in corrs)
    assert final_state["knowledge_graph_edges"] == []
    assert final_state["llm_used"] is False

    # Repeated correlate node call is idempotent
    s_obj = CaseState.model_validate(final_state)
    s_rerun = await correlate_findings_node(s_obj.model_copy(deep=True))
    assert len(s_rerun.audio_candidate_correlations) == len(corrs)

    # Disabled flag clears stale audio correlation state
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", False)
    s_off = await correlate_findings_node(s_rerun)
    assert s_off.audio_candidate_correlations == []
