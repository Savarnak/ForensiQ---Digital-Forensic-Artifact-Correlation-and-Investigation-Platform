"""
M8C.7C — Isolated synthetic tests for Audio Timeline Projection & LangGraph Integration.

Covers:
- Absolute vs recording-relative separation.
- Server-trusted anchor requirement (forged metadata `verified=True` stays UNVERIFIED_ANCHOR_CANDIDATE).
- Entity mentions attached to source transcript chunks (not promoted to standalone events).
- Regular vs exclusive diarization exclusion.
- Multiple AST windows preserved separately with uncalibrated scores.
- Multiple unanchored recordings isolated per (evidence_id, audio_analysis_id).
- Failed/partial analysis handling & cross-case rejection.
- Feature-flag disabled clearing (no stale state leakage).
- Analysis switching clears stale mentions and timeline events.
- Repeated node execution idempotency.
- Compiled LangGraph `investigation_graph.ainvoke(...)` smoke test.
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.orchestrator.brain_graph import extract_entities_node, investigation_graph, reconstruct_timeline_node
from app.orchestrator.state import CaseState
from app.services.audio.entity_mention_extractor import extract_mentions_from_bundle
from app.services.audio.observation_adapter import AudioObservationAdapter
from app.services.audio.observation_schema import AudioRecordingTimeAnchor
from app.services.audio.timeline_projection import project_audio_timelines

SHA_A = "A" * 64


def _ev(ev_id="ev-1", case_id="case-1", extracted_metadata=None):
    return SimpleNamespace(
        id=ev_id,
        case_id=case_id,
        file_name=f"{ev_id}.wav",
        file_path=f"cases/{case_id}/audio/{ev_id}.wav",
        file_type="AUDIO",
        hash_sha256=SHA_A,
        uploaded_at=datetime(2026, 12, 30, 8, 0, 0),
        extracted_metadata=extracted_metadata or {},
    )


def _bundle(
    *,
    an_id="an-1",
    ev_id="ev-1",
    case_id="case-1",
    status="COMPLETED",
    text="Meet at 18:00, email ops@example.com.",
    extracted_metadata=None,
    include_exclusive=True,
    diar_status="COMPLETED",
    event_status="COMPLETED",
):
    an = SimpleNamespace(
        id=an_id,
        evidence_id=ev_id,
        case_id=case_id,
        status=status,
        duration_sec=20.0,
        sha256_hash=SHA_A,
        sha256_verified=True,
        detected_language="en",
        language_probability=0.96,
        full_transcript=text,
        transcript_segments=[],
        asr_status="COMPLETED" if status in ("COMPLETED", "PARTIAL") else "FAILED",
        asr_model_name="models/asr/checkpoints/latest",
        asr_model_version="rev-w1",
        diarization_status=diar_status if status in ("COMPLETED", "PARTIAL") else "FAILED",
        diarization_model_name="pyannote/speaker-diarization-community-1",
        diarization_model_version="3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
        speaker_segments=[],
        event_status=event_status if status in ("COMPLETED", "PARTIAL") else "FAILED",
        event_model_name="models/audio_classification/checkpoints/latest",
        event_model_version="rev-a1",
        audio_events=[],
        created_at=datetime(2026, 12, 30, 9, 0, 0),
        signal_metrics={
            "audio_worker_analysis": {
                "schema_version": "audio_orchestration.v1",
                "analysis_id": an_id,
                "status": status,
                "workers": {
                    "whisper": {
                        "worker_type": "whisper",
                        "status": "COMPLETED" if status in ("COMPLETED", "PARTIAL") else "FAILED",
                        "model_id": "models/asr/checkpoints/latest",
                        "model_revision": "rev-w1",
                        "model_provenance": "fine_tuned",
                        "results": {"detected_language": "en", "timestamp_precision": "chunk_level_30s"},
                    },
                    "community1": {
                        "worker_type": "community1",
                        "status": diar_status if status in ("COMPLETED", "PARTIAL") else "FAILED",
                        "model_id": "pyannote/speaker-diarization-community-1",
                        "model_revision": "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
                        "model_provenance": "pretrained",
                        "results": {
                            "timestamp_precision": "segment_level",
                            "segments": [
                                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 6.0, "duration_sec": 6.0},
                                {"speaker": "SPEAKER_01", "start_sec": 5.0, "end_sec": 10.0, "duration_sec": 5.0},
                            ],
                            "exclusive_segments": [
                                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0, "duration_sec": 5.0},
                            ],
                            "overlaps": [{"start_sec": 5.0, "end_sec": 6.0, "duration_sec": 1.0}],
                        },
                    },
                    "ast": {
                        "worker_type": "ast",
                        "status": event_status if status in ("COMPLETED", "PARTIAL") else "FAILED",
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
                                    "scores": {"alarm_or_siren_pattern": 0.55},
                                    "detected_events": [{"label": "alarm_or_siren_pattern", "score": 0.55, "class_id": 2}],
                                },
                                {
                                    "window_index": 1,
                                    "start_sec": 10.0,
                                    "end_sec": 20.0,
                                    "threshold": 0.35,
                                    "scores": {"alarm_or_siren_pattern": 0.49},
                                    "detected_events": [{"label": "alarm_or_siren_pattern", "score": 0.49, "class_id": 2}],
                                },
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
        evidence=_ev(ev_id=ev_id, case_id=case_id, extracted_metadata=extracted_metadata),
        include_exclusive_diarization=include_exclusive,
    )


def test_trusted_anchor_vs_forged_metadata_anchor():
    forged_meta = {
        "recording_time_anchor": {
            "recording_start_utc": "2026-12-30T08:00:00Z",
            "source": "VERIFIED_CONTAINER_BWF_HEADER",
            "verified": True,
        }
    }
    b_forged = _bundle(extracted_metadata=forged_meta)
    mentions = [m.model_dump() for m in extract_mentions_from_bundle(b_forged)]

    # Without server-trusted anchor dict, metadata `verified=True` MUST NOT enter absolute_events
    # OR leak into AudioForensicObservation.absolute_start_timestamp!
    res_untrusted = project_audio_timelines([b_forged], case_id="case-1", audio_entity_mentions=mentions)
    assert res_untrusted.absolute_events == []
    assert len(res_untrusted.relative_timelines) == 1
    rel_evs = res_untrusted.relative_timelines[0].events
    assert len(rel_evs) == 5  # 1 chunk + 2 regular diar + 2 AST windows (1 exclusive excluded!)
    assert all(e.timestamp_status in ("UNKNOWN_ABSOLUTE", "UNVERIFIED_ANCHOR_CANDIDATE") for e in rel_evs)
    assert all(e.absolute_start_timestamp is None for e in rel_evs)
    assert any(x["reason"] == "EXCLUSIVE_DIARIZATION_NOT_PROJECTED" for x in res_untrusted.excluded_observations)

    # Entity mention IDs are attached to transcript chunk, NOT standalone timeline events
    chunk_ev = next(e for e in rel_evs if e.event_type == "AUDIO_TRANSCRIPT_CHUNK")
    assert len(chunk_ev.entity_mention_ids) == 2  # TIME_MENTION + EMAIL

    # With explicit server-trusted anchor -> promoted to absolute_events preserving relative offsets
    trusted = AudioRecordingTimeAnchor(
        recording_start_utc="2026-12-30T08:00:00Z",
        source="VERIFIED_CONTAINER_BWF_HEADER",
        verified=True,
    )
    res_trusted = project_audio_timelines(
        [b_forged],
        case_id="case-1",
        audio_entity_mentions=mentions,
        trusted_recording_anchors={"ev-1": trusted},
    )
    assert len(res_trusted.absolute_events) == 5
    assert res_trusted.relative_timelines == []
    assert res_trusted.absolute_events[0].timestamp_status == "TRUSTED_ABSOLUTE_DERIVED"
    assert res_trusted.absolute_events[0].absolute_start_timestamp == "2026-12-30T08:00:00Z"
    assert res_trusted.absolute_events[0].start_offset_sec == 0.0

    # Two adjacent AST windows remain separate (never merged) with uncalibrated score flag
    ast_evs = [e for e in res_trusted.absolute_events if e.event_type == "AUDIO_ACOUSTIC_EVENT"]
    assert len(ast_evs) == 2
    assert all(e.score_is_calibrated_confidence is False for e in ast_evs)


def test_multiple_unanchored_recordings_failed_partial_and_cross_case():
    b1 = _bundle(ev_id="ev-1", an_id="an-1")
    b2 = _bundle(ev_id="ev-2", an_id="an-2", diar_status="NOT_RUN", event_status="NOT_RUN", status="PARTIAL")
    b_fail = _bundle(ev_id="ev-3", an_id="an-3", status="FAILED")
    b_other = _bundle(ev_id="ev-x", an_id="an-x", case_id="case-OTHER")

    res = project_audio_timelines([b1, b2, b_fail, b_other], case_id="case-1")
    assert res.absolute_events == []
    assert [(rt.evidence_id, rt.audio_analysis_id) for rt in res.relative_timelines] == [
        ("ev-1", "an-1"),
        ("ev-2", "an-2"),
    ]
    assert len(res.relative_timelines[1].events) == 1  # Partial Whisper-only
    reasons = {x["reason"] for x in res.excluded_observations}
    assert "ANALYSIS_STATUS_FAILED" in reasons
    assert "CROSS_CASE_BUNDLE" in reasons


@pytest.mark.asyncio
async def test_timeline_node_feature_flag_switching_and_idempotency(monkeypatch):
    b_v1 = _bundle(an_id="an-v1").model_dump()
    b_v2 = _bundle(an_id="an-v2", text="Updated call test2@example.org.").model_dump()

    state = CaseState(
        case_id="case-1",
        case_number="CASE-TL-001",
        investigation_goal="Test timeline node.",
        audio_observation_bundles=[b_v1],
    )

    # Enabled -> populates mentions & relative timelines; idempotent on re-run
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    s1 = await extract_entities_node(state)
    s1 = await reconstruct_timeline_node(s1)
    assert len(s1.audio_relative_timelines) == 1
    assert s1.audio_relative_timelines[0]["audio_analysis_id"] == "an-v1"
    assert s1.audio_absolute_timeline_events == []
    assert s1.timeline_events == []
    assert s1.undated_activity == []

    # Repeated execution does not duplicate events
    s1_again = await reconstruct_timeline_node(s1.model_copy(deep=True))
    assert len(s1_again.audio_relative_timelines[0]["events"]) == len(s1.audio_relative_timelines[0]["events"])

    # Switching selected analysis clears stale mentions AND stale derived timeline events
    s1_again.audio_observation_bundles = [b_v2]
    s2 = await extract_entities_node(s1_again)
    s2 = await reconstruct_timeline_node(s2)
    assert len(s2.audio_relative_timelines) == 1
    assert s2.audio_relative_timelines[0]["audio_analysis_id"] == "an-v2"
    assert all(m["audio_analysis_id"] == "an-v2" for m in s2.audio_entity_mentions)

    # Disabling feature flag clears previously populated audio state (no leakage!)
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", False)
    s_off = await extract_entities_node(s2)
    s_off = await reconstruct_timeline_node(s_off)
    assert s_off.audio_entity_mentions == []
    assert s_off.audio_absolute_timeline_events == []
    assert s_off.audio_relative_timelines == []


@pytest.mark.asyncio
async def test_compiled_langgraph_audio_entity_to_timeline_propagation(monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    b = _bundle(an_id="an-graph").model_dump()
    init_state = CaseState(
        case_id="case-1",
        case_number="CASE-AUDIO-TL-GRAPH",
        investigation_goal="Validate compiled graph audio timeline integration.",
        evidence_items=[],
        audio_observation_bundles=[b],
        max_iterations=1,
    )
    final_state = await investigation_graph.ainvoke(init_state)
    rel_tls = final_state["audio_relative_timelines"]
    mentions = final_state["audio_entity_mentions"]
    assert len(rel_tls) == 1
    assert rel_tls[0]["audio_analysis_id"] == "an-graph"
    chunk = next(e for e in rel_tls[0]["events"] if e["event_type"] == "AUDIO_TRANSCRIPT_CHUNK")
    assert set(chunk["entity_mention_ids"]) == {m["mention_id"] for m in mentions}
    assert final_state["audio_absolute_timeline_events"] == []
    assert final_state["timeline_events"] == []
    assert final_state["undated_activity"] == []
    assert final_state["llm_used"] is False
