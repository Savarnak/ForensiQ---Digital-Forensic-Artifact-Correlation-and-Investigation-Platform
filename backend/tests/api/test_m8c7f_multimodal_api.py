"""
M8C.7F — Authenticated HTTP integration tests for the non-destructive
multimodal audio investigation API (`GET /capabilities`, `POST /{case_id}`).

Uses disposable in-memory SQLite with REAL persisted synthetic ORM records.
NO manual synthetic bundle injection, NO audio model inference, NO LLM calls,
NO Neon/S3 access.
"""
from __future__ import annotations

from datetime import datetime

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.database import Base, get_db
from app.core.jwt import JWTService
from app.main import app
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.case import Case
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.relationship import Relationship
from app.models.user import User, UserRole
from app.services.audio.lead_generator import generate_audio_candidate_leads

SHA_A = "A" * 64
SHA_B = "B" * 64


async def _setup_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with SessionLocal() as db:
        owner = User(id="u-owner", username="owner", email="owner@ex.com", hashed_password="x", role=UserRole.INVESTIGATOR)
        other = User(id="u-other", username="other", email="other@ex.com", hashed_password="x", role=UserRole.INVESTIGATOR)
        c1 = Case(id="case-1", case_number="CASE-M8C7F-1", title="Audio Case", description="D", assigned_investigator_id="u-owner", created_by_id="u-owner")
        c2 = Case(id="case-2", case_number="CASE-M8C7F-2", title="Other Case", description="D", assigned_investigator_id="u-other", created_by_id="u-other")
        ev_audio = Evidence(id="ev-a1", case_id="case-1", file_name="call.wav", file_path="cases/case-1/audio/call.wav", file_type="AUDIO", hash_sha256=SHA_A, extracted_metadata={})
        ev_restr = Evidence(id="ev-r1", case_id="case-1", file_name="secret.wav", file_path="cases/case-1/audio/secret.wav", file_type="AUDIO", hash_sha256=SHA_A, extracted_metadata={"storage_policy": "RESTRICTED_LOCAL_ONLY"})
        ev_meta = Evidence(id="ev-m1", case_id="case-1", file_name="meta.wav", file_path="metadata-only://audio/meta.wav", file_type="AUDIO", hash_sha256=SHA_A, extracted_metadata={"storage_tier": "METADATA_ONLY"})
        ev_chat = Evidence(id="ev-chat1", case_id="case-1", file_name="chat.txt", file_path="cases/case-1/chat.txt", file_type="CHAT_LOG", hash_sha256=SHA_B, extracted_metadata={})
        ev_other = Evidence(id="ev-x2", case_id="case-2", file_name="x.wav", file_path="cases/case-2/audio/x.wav", file_type="AUDIO", hash_sha256=SHA_A, extracted_metadata={})

        an_ok = AudioAnalysis(
            id="an-ok",
            evidence_id="ev-a1",
            case_id="case-1",
            status="COMPLETED",
            requested_tasks=["transcribe", "classify"],
            duration_sec=10.0,
            sha256_hash=SHA_A,
            sha256_verified=True,
            asr_status="COMPLETED",
            asr_model_name="models/asr/checkpoints/latest",
            asr_model_version="rev-w1",
            diarization_status="NOT_RUN",
            event_status="COMPLETED",
            event_model_name="models/audio_classification/checkpoints/latest",
            event_model_version="rev-a1",
            detected_language="en",
            full_transcript="Contact alice@example.com.",
            created_at=datetime(2026, 12, 30, 9, 0, 0),
            signal_metrics={
                "audio_worker_analysis": {
                    "schema_version": "audio_orchestration.v1",
                    "analysis_id": "an-ok",
                    "status": "COMPLETED",
                    "workers": {
                        "whisper": {"worker_type": "whisper", "status": "COMPLETED", "model_id": "models/asr/checkpoints/latest", "model_revision": "rev-w1", "model_provenance": "fine_tuned", "results": {"detected_language": "en", "timestamp_precision": "chunk_level_30s"}},
                        "ast": {"worker_type": "ast", "status": "COMPLETED", "model_id": "models/audio_classification/checkpoints/latest", "model_revision": "rev-a1", "model_provenance": "fine_tuned", "results": {"threshold": 0.35, "timestamp_precision": "window_level", "windows": [{"window_index": 0, "start_sec": 0.0, "end_sec": 10.0, "threshold": 0.35, "scores": {"alarm_or_siren_pattern": 0.58}, "detected_events": [{"label": "alarm_or_siren_pattern", "score": 0.58, "class_id": 2}]}]}},
                    },
                    "aligned_transcript_chunks": [{"start_sec": 0.0, "end_sec": 10.0, "text": "Contact alice@example.com."}],
                }
            },
        )
        an_restr = AudioAnalysis(id="an-r1", evidence_id="ev-r1", case_id="case-1", status="COMPLETED", requested_tasks=["transcribe"], sha256_hash=SHA_A, sha256_verified=True, signal_metrics={}, asr_status="COMPLETED", diarization_status="NOT_RUN", event_status="NOT_RUN")
        an_meta = AudioAnalysis(id="an-m1", evidence_id="ev-m1", case_id="case-1", status="COMPLETED", requested_tasks=["transcribe"], sha256_hash=SHA_A, sha256_verified=True, signal_metrics={}, asr_status="COMPLETED", diarization_status="NOT_RUN", event_status="NOT_RUN")
        an_other = AudioAnalysis(id="an-x2", evidence_id="ev-x2", case_id="case-2", status="COMPLETED", requested_tasks=["transcribe"], sha256_hash=SHA_A, sha256_verified=True, signal_metrics={}, asr_status="COMPLETED", diarization_status="NOT_RUN", event_status="NOT_RUN")

        f_audio = Finding(id="f-a1", case_id="case-1", evidence_id="ev-a1", tool_name="AudioForensicsPipeline", finding_type="AUDIO_ANALYSIS", content={"analysis_id": "an-ok"}, confidence=0.85, provenance={})
        f_hist = Finding(id="f-h1", case_id="case-1", evidence_id="ev-chat1", tool_name="TextEntityExtractor", finding_type="ENTITY", content={"k": 1}, confidence=0.9, provenance={})
        ent_email = Entity(id="ent-e1", case_id="case-1", entity_type="EMAIL", name="alice@example.com", identifier="alice@example.com", properties={"source_evidence_id": "ev-chat1"})
        lead_rev = Lead(id="lead-1", case_id="case-1", title="Reviewed Lead", summary="Keep", status=LeadStatus.APPROVED, reviewed_at=datetime(2026, 12, 30, 8, 0, 0), supporting_findings=["f-h1"])
        corr_ok = AudioCorrelation(id="corr-1", case_id="case-1", analysis_id="an-ok", source_evidence_id="ev-a1", target_evidence_id="ev-chat1", correlation_method="ENTITY_OVERLAP", summary="Overlap", confidence=0.6, verification_status="PENDING_REVIEW")

        db.add_all([owner, other, c1, c2, ev_audio, ev_restr, ev_meta, ev_chat, ev_other, an_ok, an_restr, an_meta, an_other, f_audio, f_hist, ent_email, lead_rev, corr_ok])
        await db.commit()

    return engine, SessionLocal


async def _snapshot(db: AsyncSession):
    return {
        "findings": sorted([(r.id, r.tool_name, r.finding_type) for r in (await db.execute(select(Finding))).scalars().all()]),
        "entities": sorted([(r.id, r.name, r.identifier) for r in (await db.execute(select(Entity))).scalars().all()]),
        "relationships": sorted([r.id for r in (await db.execute(select(Relationship))).scalars().all()]),
        "leads": sorted([(r.id, r.title, str(r.status)) for r in (await db.execute(select(Lead))).scalars().all()]),
        "analyses": sorted([(r.id, r.status) for r in (await db.execute(select(AudioAnalysis))).scalars().all()]),
        "correlations": sorted([(r.id, r.verification_status) for r in (await db.execute(select(AudioCorrelation))).scalars().all()]),
    }


def test_lead_missing_hash_downgrades_to_contextual_association():
    corrs = [
        {
            "correlation_id": "c-unk",
            "case_id": "case-1",
            "source_evidence_id": "ev-a1",
            "target_evidence_id": "ev-chat1",
            "source_audio_analysis_id": "an-1",
            "correlation_type": "EXACT_IDENTIFIER_MATCH",
            "normalized_matching_value": "test@example.com",
            "matching_method": "exact_typed_identifier_match",
            "source_evidence_sha256": SHA_A,
            "target_evidence_sha256": None,  # Unknown hash cannot establish corroboration!
            "verification_status": "UNVERIFIED_CANDIDATE",
        }
    ]
    res = generate_audio_candidate_leads(case_id="case-1", candidate_correlations=corrs)
    assert len(res.candidate_leads) == 1
    assert res.candidate_leads[0].lead_category == "CONTEXTUAL_ASSOCIATION"
    assert res.candidate_leads[0].support_summary.known_unique_content_count == 1
    assert res.candidate_leads[0].support_summary.unknown_hash_evidence_count == 1


@pytest.mark.asyncio
async def test_authenticated_multimodal_api_security_and_zero_mutation(monkeypatch):
    engine, SessionLocal = await _setup_db()

    async def override_get_db():
        async with SessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    owner_tok = JWTService.create_access_token(subject="u-owner", claims={"username": "owner", "role": "INVESTIGATOR"})
    other_tok = JWTService.create_access_token(subject="u-other", claims={"username": "other", "role": "INVESTIGATOR"})
    owner_hdr = {"Authorization": f"Bearer {owner_tok}"}
    other_hdr = {"Authorization": f"Bearer {other_tok}"}

    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            # 1. Default disabled -> capabilities reports false, POST returns 503
            monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", False)
            cap = await client.get("/api/orchestrator/multimodal-audio/capabilities", headers=owner_hdr)
            assert cap.status_code == 200
            assert cap.json()["audio_investigation_integration_enabled"] is False
            r_off = await client.post(
                "/api/orchestrator/multimodal-audio/case-1",
                headers=owner_hdr,
                json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}]},
            )
            assert r_off.status_code == 503

            # 2. Enable flag for isolated test
            monkeypatch.setattr(settings, "AUDIO_INVESTIGATION_INTEGRATION_ENABLED", True)

            # Unauthenticated -> 401
            assert (await client.post("/api/orchestrator/multimodal-audio/case-1", json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}]})).status_code == 401

            # Unauthorized user -> 403
            assert (await client.post("/api/orchestrator/multimodal-audio/case-1", headers=other_hdr, json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}]})).status_code == 403

            # Cross-case, restricted, metadata-only -> 403
            for ev_id, an_id in [("ev-x2", "an-x2"), ("ev-r1", "an-r1"), ("ev-m1", "an-m1")]:
                r_bad = await client.post(
                    "/api/orchestrator/multimodal-audio/case-1",
                    headers=owner_hdr,
                    json={"selected_audio_analyses": [{"evidence_id": ev_id, "analysis_id": an_id}]},
                )
                assert r_bad.status_code == 403

            # Forged bundle / duplicate / conflicting selections -> 422
            assert (await client.post("/api/orchestrator/multimodal-audio/case-1", headers=owner_hdr, json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}], "audio_observation_bundles": []})).status_code == 422
            assert (await client.post("/api/orchestrator/multimodal-audio/case-1", headers=owner_hdr, json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}, {"evidence_id": "ev-a1", "analysis_id": "an-ok"}]})).status_code == 422
            assert (await client.post("/api/orchestrator/multimodal-audio/case-1", headers=owner_hdr, json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}, {"evidence_id": "ev-a1", "analysis_id": "an-other"}]})).status_code == 422

            # Snapshot DB before valid execution
            async with SessionLocal() as snap_db:
                before = await _snapshot(snap_db)

            # Valid authenticated DB-backed execution (measure timing & response size)
            import time as _time
            t0 = _time.perf_counter()
            r_ok = await client.post(
                "/api/orchestrator/multimodal-audio/case-1",
                headers=owner_hdr,
                json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}]},
            )
            elapsed_ms = (_time.perf_counter() - t0) * 1000.0
            assert r_ok.status_code == 200
            assert len(r_ok.content) < 512_000
            assert elapsed_ms < 5000.0
            body = r_ok.json()
            assert body["transient"] is True
            assert body["persistence_mode"] == "TRANSIENT_NON_PERSISTED"
            assert body["observation_summaries"][0]["source_finding_id"] == "f-a1"
            assert len(body["audio_entity_mentions"]) == 1
            assert body["audio_entity_mentions"][0]["normalized_value"] == "alice@example.com"
            assert len(body["audio_relative_timelines"]) == 1

            # Explicit M8C.7G Task 2 assertion: pre-loaded canonical Entity `ent-e1` was PRESERVED
            # through extract_entities_node and matched alice@example.com across audio + chat!
            email_corrs = [
                c for c in body["audio_candidate_correlations"]
                if c.get("target_entity_or_artifact_ref") == "ent-e1"
                and c.get("normalized_matching_value") == "alice@example.com"
            ]
            assert len(email_corrs) == 1
            assert email_corrs[0]["correlation_type"] == "EXACT_IDENTIFIER_MATCH"
            email_leads = [
                ld for ld in body["audio_candidate_leads"]
                if ld["lead_category"] == "SHARED_STRUCTURED_IDENTIFIER"
                and "alice@example.com" in ld["title"]
            ]
            assert len(email_leads) == 1
            assert email_leads[0]["support_summary"]["known_unique_content_count"] == 2
            assert email_leads[0]["review_status"] == "PENDING_REVIEW"
            assert email_leads[0]["confidence"] is None
            assert all(ld["review_status"] == "PENDING_REVIEW" and ld["confidence"] is None for ld in body["audio_candidate_leads"])

            # Verify no sensitive local paths or raw speaker embeddings in serialized response
            raw_json_str = r_ok.text.lower()
            assert "speaker_embeddings" not in raw_json_str
            assert "c:\\users\\" not in raw_json_str

            # Deterministic repeat returns identical lead & correlation IDs
            r_ok2 = await client.post(
                "/api/orchestrator/multimodal-audio/case-1",
                headers=owner_hdr,
                json={"selected_audio_analyses": [{"evidence_id": "ev-a1", "analysis_id": "an-ok"}]},
            )
            assert r_ok2.status_code == 200
            assert [l["lead_id"] for l in r_ok2.json()["audio_candidate_leads"]] == [l["lead_id"] for l in body["audio_candidate_leads"]]

            # Snapshot DB after execution -> ZERO mutations!
            async with SessionLocal() as snap_db:
                after = await _snapshot(snap_db)
            assert before == after
    finally:
        app.dependency_overrides.pop(get_db, None)
        await engine.dispose()
