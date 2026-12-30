"""
M8C.7B — Isolated synthetic tests for:
1. M8C.7A validation gap closures.
2. Deterministic AudioEntityMention extraction (EN, HI, TA Unicode preservation).
3. Anonymous recording/analysis-scoped speaker association.
4. `extract_entities_node` integration behind `AUDIO_INVESTIGATION_INTEGRATION_ENABLED`.
5. Compiled LangGraph workflow smoke test (no ML, no LLM, no DB mutations).
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import Base
from app.models.audio_evidence import AudioAnalysis
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User, UserRole
from app.orchestrator.brain_graph import extract_entities_node, investigation_graph
from app.orchestrator.state import CaseState
from app.services.audio.entity_mention_extractor import extract_mentions_from_bundle
from app.services.audio.observation_adapter import AudioObservationAdapter
from app.services.audio.observation_schema import AudioRecordingTimeAnchor

SHA_A = "A" * 64
SHA_B = "B" * 64


def _ev(ev_id="ev-1", case_id="case-1", hash_sha256=SHA_A, extracted_metadata=None):
    return SimpleNamespace(
        id=ev_id,
        case_id=case_id,
        file_name="sample.wav",
        file_path=f"cases/{case_id}/audio/sample.wav",
        file_type="AUDIO",
        hash_sha256=hash_sha256,
        uploaded_at=datetime(2026, 12, 30, 8, 0, 0),
        extracted_metadata=extracted_metadata or {},
    )


def _an(
    *,
    an_id="an-1",
    ev_id="ev-1",
    case_id="case-1",
    status="COMPLETED",
    chunks=None,
    segments=None,
    exclusive_segments=None,
    lang="en",
    sha256_verified=True,
    worker_input_sha=None,
    asr_status="COMPLETED",
    diar_status="COMPLETED",
):
    wm = {
        "audio_worker_analysis": {
            "schema_version": "audio_orchestration.v1",
            "analysis_id": an_id,
            "status": status,
            "workers": {
                "whisper": {
                    "worker_type": "whisper",
                    "status": asr_status,
                    "model_id": "models/asr/checkpoints/latest",
                    "model_revision": "rev-w1",
                    "model_provenance": "fine_tuned",
                    "results": {"detected_language": lang, "timestamp_precision": "chunk_level_30s"},
                },
                "community1": {
                    "worker_type": "community1",
                    "status": diar_status,
                    "model_id": "pyannote/speaker-diarization-community-1",
                    "model_revision": "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
                    "model_provenance": "pretrained",
                    "results": {
                        "timestamp_precision": "segment_level",
                        "segments": segments or [],
                        "exclusive_segments": exclusive_segments or [],
                        "overlaps": [],
                    },
                },
            },
            "aligned_transcript_chunks": chunks or [],
        }
    }
    if worker_input_sha is not None:
        wm["audio_worker_analysis"]["input_audio_sha256"] = worker_input_sha
    return SimpleNamespace(
        id=an_id,
        evidence_id=ev_id,
        case_id=case_id,
        status=status,
        duration_sec=30.0,
        sha256_hash=SHA_A,
        sha256_verified=sha256_verified,
        signal_metrics=wm,
        detected_language=lang,
        language_probability=0.95,
        full_transcript=" ".join(c.get("text", "") for c in (chunks or [])),
        transcript_segments=[],
        asr_status=asr_status,
        asr_model_name="models/asr/checkpoints/latest",
        asr_model_version="rev-w1",
        diarization_status=diar_status,
        diarization_model_name="pyannote/speaker-diarization-community-1",
        diarization_model_version="3533c8cf8e369892e6b79ff1bf80f7b0286a54ee",
        speaker_segments=[],
        event_status="NOT_RUN",
        event_model_name=None,
        event_model_version=None,
        audio_events=[],
        created_at=datetime(2026, 12, 30, 9, 0, 0),
    )


# ---------------------------------------------------------------------------
# M8C.7A gap closures
# ---------------------------------------------------------------------------

def test_m8c7a_gap_untrusted_anchor_source_rejected_even_when_verified_true():
    with pytest.raises(ValidationError, match="allowlist"):
        AudioRecordingTimeAnchor(
            recording_start_utc="2026-12-30T08:00:00Z",
            source="ARBITRARY_CUSTOM_NOTE",
            verified=True,
        )


def test_m8c7a_gap_integrity_unverified_and_worker_hash_mismatch():
    b = AudioObservationAdapter.project_analysis(
        analysis=_an(sha256_verified=False),
        evidence=_ev(),
    )
    assert b.integrity_status == "UNVERIFIED"

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        AudioObservationAdapter.project_analysis(
            analysis=_an(worker_input_sha=SHA_B),
            evidence=_ev(),
        )


def test_m8c7a_gap_correlation_source_evidence_ownership():
    an = _an()
    corr_bad = SimpleNamespace(
        id="c-bad",
        case_id="case-1",
        analysis_id="an-1",
        source_evidence_id="ev-OTHER",
        target_evidence_id=None,
        correlation_method="ENTITY_OVERLAP",
        verification_status="PENDING_REVIEW",
        confidence=0.5,
        summary="Wrong source evidence",
        relevant_timestamps=[],
    )
    b = AudioObservationAdapter.project_analysis(
        analysis=an, evidence=_ev(), correlations=[corr_bad]
    )
    assert b.correlation_references == []


@pytest.mark.asyncio
async def test_m8c7a_gap_deterministic_tie_break_on_equal_created_at():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with SessionLocal() as db:
        tied_ts = datetime(2026, 12, 30, 10, 0, 0)
        db.add_all([
            User(id="u1", username="u1", email="u1@ex.com", hashed_password="x", role=UserRole.INVESTIGATOR),
            Case(id="c1", case_number="CASE-TIE", title="T", description="D", assigned_investigator_id="u1", created_by_id="u1"),
            Evidence(id="e1", case_id="c1", file_name="a.wav", file_path="cases/c1/a.wav", file_type="AUDIO", hash_sha256=SHA_A),
            AudioAnalysis(id="an-aaa", evidence_id="e1", case_id="c1", status="COMPLETED", requested_tasks=["transcribe"], sha256_hash=SHA_A, sha256_verified=True, signal_metrics={}, asr_status="COMPLETED", diarization_status="NOT_RUN", event_status="NOT_RUN", created_at=tied_ts),
            AudioAnalysis(id="an-zzz", evidence_id="e1", case_id="c1", status="COMPLETED", requested_tasks=["transcribe"], sha256_hash=SHA_A, sha256_verified=True, signal_metrics={}, asr_status="COMPLETED", diarization_status="NOT_RUN", event_status="NOT_RUN", created_at=tied_ts),
        ])
        await db.commit()
        user = await db.get(User, "u1")
        bundle = await AudioObservationAdapter.load_and_project_analysis(
            db, case_id="c1", evidence_id="e1", user=user
        )
        assert bundle.analysis_id == "an-zzz"
        assert bundle.selection_policy == "LATEST_COMPLETED"
    await engine.dispose()


# ---------------------------------------------------------------------------
# M8C.7B extraction, Unicode preservation, and speaker association
# ---------------------------------------------------------------------------

def test_english_structured_and_heuristic_mentions_and_spans():
    text = (
        "Mr. Alice Smith called from Chennai via alice@example.com or +91 98765 43210, "
        "check https://portal.example.org/login and server.local IP 10.20.30.40, "
        "contact @cyber_lead on 2026-12-30 at 14:30, file C:\\temp\\notes.txt at Acme Corp."
    )
    bundle = AudioObservationAdapter.project_analysis(
        analysis=_an(
            chunks=[{"start_sec": 0.0, "end_sec": 12.0, "text": text}],
            segments=[{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 10.0, "duration_sec": 10.0}],
            exclusive_segments=[{"speaker": "SPEAKER_01", "start_sec": 0.0, "end_sec": 10.0, "duration_sec": 10.0}],
        ),
        evidence=_ev(),
        include_exclusive_diarization=True,
    )
    mentions = extract_mentions_from_bundle(bundle)
    types = {m.entity_type for m in mentions}
    assert {
        "EMAIL", "PHONE_CANDIDATE", "URL", "DOMAIN", "IP_ADDRESS",
        "ACCOUNT_HANDLE", "DATE_MENTION", "TIME_MENTION", "FILE_PATH",
        "PERSON_MENTION", "LOCATION_MENTION", "ORGANIZATION_MENTION",
    }.issubset(types)

    for m in mentions:
        assert text[m.char_start:m.char_end] == m.raw_text
        assert m.confidence is None
        assert m.verification_status == "MACHINE_GENERATED_UNVERIFIED"
        assert m.absolute_start_timestamp is None  # Mentioned time != recording time
        # Regular diarization ONLY (SPEAKER_00); exclusive SPEAKER_01 NOT counted!
        assert m.speaker_association_status == "SINGLE_CANDIDATE"
        assert [s.speaker_label for s in m.speaker_associations] == ["SPEAKER_00"]
        assert m.is_speaker_ambiguous is False


def test_hindi_and_tamil_unicode_preserved_verbatim():
    hi_text = "कृपया alice@example.com पर 2026-12-30 को संपर्क करें"
    ta_text = "தயவுசெய்து bob@example.org மற்றும் +91 90000 11111 தொடர்பு கொள்ளவும்"
    b_hi = AudioObservationAdapter.project_analysis(
        analysis=_an(an_id="an-hi", ev_id="ev-hi", lang="hi", chunks=[{"start_sec": 0.0, "end_sec": 8.0, "text": hi_text}], diar_status="NOT_RUN", status="PARTIAL"),
        evidence=_ev(ev_id="ev-hi"),
    )
    b_ta = AudioObservationAdapter.project_analysis(
        analysis=_an(an_id="an-ta", ev_id="ev-ta", lang="ta", chunks=[{"start_sec": 0.0, "end_sec": 8.0, "text": ta_text}], diar_status="NOT_RUN", status="PARTIAL"),
        evidence=_ev(ev_id="ev-ta"),
    )
    m_hi = extract_mentions_from_bundle(b_hi)
    m_ta = extract_mentions_from_bundle(b_ta)
    assert any(m.entity_type == "EMAIL" and m.normalized_value == "alice@example.com" for m in m_hi)
    assert any(m.entity_type == "EMAIL" and m.normalized_value == "bob@example.org" for m in m_ta)
    assert b_hi.observations[0].transcript_text == hi_text
    assert b_ta.observations[0].transcript_text == ta_text
    assert all(m.speaker_association_status == "UNKNOWN" for m in m_hi)


def test_multi_speaker_ambiguity_and_scoped_speaker_isolation():
    b1 = AudioObservationAdapter.project_analysis(
        analysis=_an(
            an_id="an-1",
            ev_id="ev-1",
            chunks=[{"start_sec": 0.0, "end_sec": 10.0, "text": "Email ops@example.com or ops@example.com."}],
            segments=[
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0, "duration_sec": 5.0},
                {"speaker": "SPEAKER_01", "start_sec": 4.0, "end_sec": 9.0, "duration_sec": 5.0},
            ],
        ),
        evidence=_ev(ev_id="ev-1"),
    )
    b2 = AudioObservationAdapter.project_analysis(
        analysis=_an(
            an_id="an-2",
            ev_id="ev-2",
            chunks=[{"start_sec": 0.0, "end_sec": 5.0, "text": "Email ops@example.com."}],
            segments=[{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0, "duration_sec": 5.0}],
        ),
        evidence=_ev(ev_id="ev-2"),
    )
    m1 = [m for m in extract_mentions_from_bundle(b1) if m.entity_type == "EMAIL"]
    m2 = [m for m in extract_mentions_from_bundle(b2) if m.entity_type == "EMAIL"]

    # Two distinct spans sharing the same normalized_value stay distinct
    assert len(m1) == 2
    assert m1[0].mention_id != m1[1].mention_id
    assert m1[0].speaker_association_status == "AMBIGUOUS_MULTI_SPEAKER"
    assert m1[0].is_speaker_ambiguous is True

    # Scoped speaker IDs isolate SPEAKER_00 across recordings/analyses
    assert m1[0].speaker_associations[0].scoped_speaker_id != m2[0].speaker_associations[0].scoped_speaker_id


# ---------------------------------------------------------------------------
# LangGraph node & compiled graph integration tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_extract_entities_node_feature_flag_idempotency_and_cross_case(monkeypatch):
    bundle_ok = AudioObservationAdapter.project_analysis(
        analysis=_an(chunks=[{"start_sec": 0.0, "end_sec": 5.0, "text": "Reach test@example.com."}]),
        evidence=_ev(),
    ).model_dump()
    bundle_wrong_case = AudioObservationAdapter.project_analysis(
        analysis=_an(an_id="an-x", case_id="case-OTHER", ev_id="ev-x", chunks=[{"start_sec": 0.0, "end_sec": 5.0, "text": "bad@example.com"}]),
        evidence=_ev(ev_id="ev-x", case_id="case-OTHER"),
    ).model_dump()

    state = CaseState(
        case_id="case-1",
        case_number="CASE-AUDIO-001",
        investigation_goal="Check audio mentions.",
        audio_observation_bundles=[bundle_ok, bundle_wrong_case],
    )

    # Disabled by default -> skipped
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", False)
    s_off = await extract_entities_node(state.model_copy(deep=True))
    assert s_off.audio_entity_mentions == []

    # Enabled -> populates transient audio_entity_mentions, skips cross-case, idempotent on re-run
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    s_on = await extract_entities_node(state.model_copy(deep=True))
    assert len(s_on.audio_entity_mentions) == 1
    assert s_on.audio_entity_mentions[0]["normalized_value"] == "test@example.com"
    assert s_on.knowledge_graph_nodes == []

    s_rerun = await extract_entities_node(s_on)
    assert len(s_rerun.audio_entity_mentions) == 1


@pytest.mark.asyncio
async def test_compiled_langgraph_preserves_audio_mentions_with_no_llm_or_ml(monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    bundle_ok = AudioObservationAdapter.project_analysis(
        analysis=_an(chunks=[{"start_sec": 0.0, "end_sec": 5.0, "text": "Email alpha@example.com."}]),
        evidence=_ev(),
    ).model_dump()
    init_state = CaseState(
        case_id="case-1",
        case_number="CASE-AUDIO-GRAPH",
        investigation_goal="Validate compiled graph audio mention propagation.",
        evidence_items=[],
        audio_observation_bundles=[bundle_ok],
        max_iterations=1,
    )
    final_state = await investigation_graph.ainvoke(init_state)
    mentions = final_state["audio_entity_mentions"] if isinstance(final_state, dict) else final_state.audio_entity_mentions
    assert len(mentions) == 1
    assert mentions[0]["normalized_value"] == "alpha@example.com"
    assert mentions[0]["verification_status"] == "MACHINE_GENERATED_UNVERIFIED"
    llm_used = final_state["llm_used"] if isinstance(final_state, dict) else final_state.llm_used
    assert llm_used is False
