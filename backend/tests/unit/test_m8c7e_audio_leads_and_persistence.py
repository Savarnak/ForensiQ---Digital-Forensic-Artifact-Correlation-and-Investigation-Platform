"""
M8C.7E — Isolated synthetic tests for:
1. Finding-deletion hazard fix in `orchestrator.py` (disposable SQLite).
2. Correlation correctness fixes (invalid phone, unknown-hash count).
3. Multimodal `AudioCandidateLead` generation, grouping, and explainability.
4. `generate_leads_node` and compiled LangGraph end-to-end validation.
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.api.orchestrator import run_investigation
from app.core.config import settings
from app.core.database import Base
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.user import User, UserRole
from app.orchestrator.brain_graph import generate_leads_node, investigation_graph
from app.orchestrator.state import CaseState
from app.services.audio.correlation_engine import (
    _normalize_identifier,
    correlate_audio_with_case_artifacts,
)
from app.services.audio.lead_generator import generate_audio_candidate_leads
from app.services.audio.observation_adapter import AudioObservationAdapter

SHA_A = "A" * 64
SHA_B = "B" * 64
SHA_C = "C" * 64


def test_phone_normalization_rejects_dummy_and_overlong():
    assert _normalize_identifier("PHONE_CANDIDATE", "0000000000") is None
    assert _normalize_identifier("PHONE_CANDIDATE", "1234567890123456") is None
    assert _normalize_identifier("PHONE_CANDIDATE", "555-1234") is None
    assert _normalize_identifier("PHONE_CANDIDATE", "+91 98765-43210") == "919876543210"


def test_lead_generation_grouping_promotion_and_explainability():
    base_corrs = [
        {
            "correlation_id": "c1",
            "case_id": "case-1",
            "source_evidence_id": "ev-audio-1",
            "target_evidence_id": "ev-chat-1",
            "source_observation_id": "obs-1",
            "source_audio_analysis_id": "an-1",
            "source_entity_mention_id": "m-1",
            "source_finding_references": ["find-a1"],
            "correlation_type": "EXACT_IDENTIFIER_MATCH",
            "normalized_matching_value": "alice@example.com",
            "matching_method": "exact_typed_identifier_match",
            "source_model": "models/asr/checkpoints/latest",
            "source_model_revision": "rev-w1",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": SHA_B,
            "verification_status": "UNVERIFIED_CANDIDATE",
        },
        {
            "correlation_id": "c2",
            "case_id": "case-1",
            "source_evidence_id": "ev-audio-1",
            "target_evidence_id": "ev-email-1",
            "source_observation_id": "obs-1",
            "source_audio_analysis_id": "an-1",
            "source_entity_mention_id": "m-2",
            "source_finding_references": ["find-a1"],
            "correlation_type": "EXACT_IDENTIFIER_MATCH",
            "normalized_matching_value": "alice@example.com",
            "matching_method": "exact_typed_identifier_match",
            "source_model": "models/asr/checkpoints/latest",
            "source_model_revision": "rev-w1",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": SHA_C,
            "verification_status": "UNVERIFIED_CANDIDATE",
        },
        # Duplicate content SHA_A must NOT inflate known unique count
        {
            "correlation_id": "c3-dup",
            "case_id": "case-1",
            "source_evidence_id": "ev-audio-dup",
            "target_evidence_id": "ev-chat-1",
            "source_observation_id": "obs-dup",
            "source_audio_analysis_id": "an-1",
            "correlation_type": "EXACT_IDENTIFIER_MATCH",
            "normalized_matching_value": "dup@example.com",
            "matching_method": "exact_typed_identifier_match",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": SHA_A,
            "verification_status": "UNVERIFIED_CANDIDATE",
        },
        # Weak contextual heuristic
        {
            "correlation_id": "c4-ctx",
            "case_id": "case-1",
            "source_evidence_id": "ev-audio-1",
            "target_evidence_id": "ev-doc-1",
            "source_observation_id": "obs-1",
            "source_audio_analysis_id": "an-1",
            "correlation_type": "HEURISTIC_CONTEXTUAL_ASSOCIATION",
            "normalized_matching_value": "chennai",
            "matching_method": "heuristic_case_insensitive_match",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": None,  # Unknown hash tracked separately!
            "verification_status": "UNVERIFIED_CANDIDATE",
        },
        # Within-recording acoustic context
        {
            "correlation_id": "c5-ast",
            "case_id": "case-1",
            "source_evidence_id": "ev-audio-1",
            "target_evidence_id": "ev-audio-1",
            "source_observation_id": "obs-1",
            "target_observation_id": "obs-ast-1",
            "source_audio_analysis_id": "an-1",
            "correlation_type": "WITHIN_RECORDING_TEMPORAL_OVERLAP",
            "normalized_matching_value": "alarm_or_siren_pattern",
            "matching_method": "within_recording_interval_overlap",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": SHA_A,
            "verification_status": "UNVERIFIED_CANDIDATE",
        },
        # Cross-case correlation must be excluded
        {
            "correlation_id": "c6-cross",
            "case_id": "case-OTHER",
            "source_evidence_id": "ev-x",
            "source_audio_analysis_id": "an-x",
            "correlation_type": "EXACT_IDENTIFIER_MATCH",
            "normalized_matching_value": "leak@example.com",
            "matching_method": "exact_typed_identifier_match",
        },
    ]

    res = generate_audio_candidate_leads(case_id="case-1", candidate_correlations=base_corrs)
    cats = {ld.lead_category for ld in res.candidate_leads}
    assert "MULTI_ARTIFACT_CORROBORATION" in cats
    assert "CONTEXTUAL_ASSOCIATION" in cats
    assert "RECORDING_RELATIVE_ACOUSTIC_CONTEXT" in cats
    assert any(x["reason"] == "SINGLE_UNIQUE_CONTENT_ONLY" for x in res.excluded_correlations)
    assert any(x["reason"] == "CROSS_CASE_CORRELATION" for x in res.excluded_correlations)

    ctx_lead = next(ld for ld in res.candidate_leads if ld.lead_category == "CONTEXTUAL_ASSOCIATION")
    assert ctx_lead.support_summary.unknown_hash_evidence_count == 1
    assert ctx_lead.support_summary.known_unique_content_count == 1

    for ld in res.candidate_leads:
        assert ld.review_status == "PENDING_REVIEW"
        assert ld.confidence is None
        assert any("Hindi" in lim and "Tamil" in lim for lim in ld.limitations)
        assert ld.alternative_explanations
        assert ld.recommended_actions


@pytest.mark.asyncio
async def test_orchestrator_rerun_preserves_protected_findings():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with SessionLocal() as db:
        user = User(id="u1", username="inv", email="inv@ex.com", hashed_password="x", role=UserRole.INVESTIGATOR)
        case = Case(id="case-p", case_number="CASE-PROTECT", title="Protect", description="D", assigned_investigator_id="u1", created_by_id="u1")
        ev = Evidence(id="ev-p", case_id="case-p", file_name="a.wav", file_path="cases/case-p/a.wav", file_type="AUDIO", hash_sha256=SHA_A)
        f_audio = Finding(id="f-audio", case_id="case-p", evidence_id="ev-p", tool_name="AudioForensicsPipeline", finding_type="AUDIO_ANALYSIS", content={"analysis_id": "an-1"}, confidence=0.85, provenance={})
        f_supp = Finding(id="f-supp", case_id="case-p", evidence_id="ev-p", tool_name="SupplementalTool", finding_type="ACTIVITY", content={"k": 1}, confidence=0.9, provenance={"source": "M6B", "supplemental": True})
        f_rev = Finding(id="f-rev", case_id="case-p", evidence_id="ev-p", tool_name="TextEntityExtractor", finding_type="ENTITY", content={"k": 2}, confidence=0.9, provenance={})
        f_regen = Finding(id="f-regen", case_id="case-p", evidence_id="ev-p", tool_name="TextEntityExtractor", finding_type="ENTITY", content={"old": True}, confidence=0.9, provenance={})
        f_other = Finding(id="f-other", case_id="case-p", evidence_id="ev-p", tool_name="UnrelatedHistoricalTool", finding_type="HIST", content={"h": 1}, confidence=0.9, provenance={})
        lead_rev = Lead(id="lead-rev", case_id="case-p", title="Reviewed Lead", summary="S", status=LeadStatus.APPROVED, reviewed_at=datetime(2026, 12, 30, 9, 0, 0), supporting_findings=["f-rev"])
        db.add_all([user, case, ev, f_audio, f_supp, f_rev, f_regen, f_other, lead_rev])
        await db.commit()

        fake_graph_state = {
            "tasks": [],
            "raw_findings": [
                {"evidence_id": "ev-p", "tool_name": "TextEntityExtractor", "finding_type": "ENTITY", "content": {"new": True}, "confidence": 0.9, "provenance": {}}
            ],
            "knowledge_graph_nodes": [],
            "knowledge_graph_edges": [],
            "timeline_events": [],
            "undated_activity": [],
            "evidence_gaps": [],
            "evidence_contradictions": [],
            "detected_anomalies": [],
            "proposed_leads": [],
            "audit_events": [],
            "execution_logs": [],
            "agent_telemetry": [],
            "investigation_summary": "Done",
            "case_profile": "GENERIC",
            "llm_used": False,
        }
        fake_req = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"), headers={})
        with patch("app.api.orchestrator.investigation_graph.ainvoke", new=AsyncMock(return_value=fake_graph_state)), \
             patch("app.api.orchestrator.check_rate_limit", return_value=None):
            await run_investigation(case_id="case-p", request=fake_req, current_user=user, db=db)

        remaining_ids = {f.id for f in (await db.execute(select(Finding).filter(Finding.case_id == "case-p"))).scalars().all()}
        assert "f-audio" in remaining_ids
        assert "f-supp" in remaining_ids
        assert "f-rev" in remaining_ids
        assert "f-other" in remaining_ids
        assert "f-regen" not in remaining_ids  # Replaced cleanly by new run!

    await engine.dispose()


@pytest.mark.asyncio
async def test_compiled_langgraph_full_audio_pipeline_to_candidate_leads(monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)
    an = SimpleNamespace(
        id="an-e2e",
        evidence_id="ev-e2e",
        case_id="case-e2e",
        status="COMPLETED",
        duration_sec=10.0,
        sha256_hash=SHA_A,
        sha256_verified=True,
        detected_language="en",
        language_probability=0.95,
        full_transcript="Contact ops@example.com.",
        transcript_segments=[],
        asr_status="COMPLETED",
        asr_model_name="models/asr/checkpoints/latest",
        asr_model_version="rev-w1",
        diarization_status="NOT_RUN",
        diarization_model_name=None,
        diarization_model_version=None,
        speaker_segments=[],
        event_status="COMPLETED",
        event_model_name="models/audio_classification/checkpoints/latest",
        event_model_version="rev-a1",
        audio_events=[],
        created_at=datetime(2026, 12, 30, 9, 0, 0),
        signal_metrics={
            "audio_worker_analysis": {
                "schema_version": "audio_orchestration.v1",
                "analysis_id": "an-e2e",
                "status": "COMPLETED",
                "workers": {
                    "whisper": {"worker_type": "whisper", "status": "COMPLETED", "model_id": "models/asr/checkpoints/latest", "model_revision": "rev-w1", "model_provenance": "fine_tuned", "results": {"detected_language": "en", "timestamp_precision": "chunk_level_30s"}},
                    "ast": {"worker_type": "ast", "status": "COMPLETED", "model_id": "models/audio_classification/checkpoints/latest", "model_revision": "rev-a1", "model_provenance": "fine_tuned", "results": {"threshold": 0.35, "timestamp_precision": "window_level", "windows": [{"window_index": 0, "start_sec": 0.0, "end_sec": 10.0, "threshold": 0.35, "scores": {"alarm_or_siren_pattern": 0.62}, "detected_events": [{"label": "alarm_or_siren_pattern", "score": 0.62, "class_id": 2}]}]}},
                },
                "aligned_transcript_chunks": [{"start_sec": 0.0, "end_sec": 10.0, "text": "Contact ops@example.com."}],
            }
        },
    )
    ev = SimpleNamespace(
        id="ev-e2e", case_id="case-e2e", file_name="e2e.wav", file_path="cases/case-e2e/e2e.wav",
        file_type="AUDIO", hash_sha256=SHA_A, uploaded_at=datetime(2026, 12, 30, 8, 0, 0), extracted_metadata={},
    )
    bundle = AudioObservationAdapter.project_analysis(analysis=an, evidence=ev, source_finding_id="find-e2e").model_dump()
    state = CaseState(
        case_id="case-e2e",
        case_number="CASE-AUDIO-E2E",
        investigation_goal="Validate full transient audio intelligence sequence.",
        evidence_items=[{"id": "ev-e2e", "hash_sha256": SHA_A}],
        audio_observation_bundles=[bundle],
        max_iterations=1,
    )
    final_state = await investigation_graph.ainvoke(state)
    leads = final_state["audio_candidate_leads"]
    assert len(leads) == 1
    assert leads[0]["lead_category"] == "RECORDING_RELATIVE_ACOUSTIC_CONTEXT"
    assert leads[0]["review_status"] == "PENDING_REVIEW"
    assert leads[0]["confidence"] is None
    assert final_state["llm_used"] is False

    # Disabled flag clears stale audio leads
    monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", False)
    s_off = await generate_leads_node(CaseState.model_validate(final_state))
    assert s_off.audio_candidate_leads == []
