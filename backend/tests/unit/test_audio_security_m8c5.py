"""
Isolated security regression tests for M8C.5 audio endpoint hardening.

Covers:
1. RESTRICTED_LOCAL_ONLY audio evidence rejected with HTTP 403.
2. METADATA_ONLY audio evidence rejected with HTTP 403.
3. Non-admin investigator audio analysis rejected on shared benchmark case (HTTP 403).
4. Non-admin investigator correlation review rejected on shared benchmark case (HTTP 403).
5. Speaker comparison authorizes both evidence IDs and rejects restricted/cross-case access (HTTP 403).
"""
import uuid
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.core.jwt import JWTService
from app.core.security import PasswordSecurity
from app.main import app
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User, UserRole

CASE_004_ID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"


@pytest.mark.asyncio
async def test_audio_security_guards_m8c5(tmp_path):
    db_file = tmp_path / "audio_sec_m8c5.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", future=True)
    Session = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    inv_id = str(uuid.uuid4())
    other_inv_id = str(uuid.uuid4())
    priv_case_id = str(uuid.uuid4())
    restricted_ev_id = str(uuid.uuid4())
    meta_only_ev_id = str(uuid.uuid4())
    bench_audio_id = str(uuid.uuid4())
    priv_audio_id = str(uuid.uuid4())
    analysis_id = str(uuid.uuid4())
    corr_id = str(uuid.uuid4())

    async with Session() as s:
        s.add_all([
            User(
                id=inv_id,
                username="m8c5_inv",
                email="m8c5_inv@forensiq.internal",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True,
            ),
            User(
                id=other_inv_id,
                username="m8c5_other",
                email="m8c5_other@forensiq.internal",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True,
            ),
            Case(
                id=CASE_004_ID,
                case_number="CASE-2004-NIST-SCHARDT-004",
                title="Shared Benchmark 004",
                case_profile="WINDOWS_SCHARDT_004",
            ),
            Case(
                id=priv_case_id,
                case_number="CASE-PRIV-OTHER",
                title="Other Investigator Case",
                assigned_investigator_id=other_inv_id,
                created_by_id=other_inv_id,
            ),
        ])
        await s.flush()

        s.add_all([
            Evidence(
                id=restricted_ev_id,
                case_id=CASE_004_ID,
                file_name="restricted.wav",
                file_path="",
                file_type="AUDIO",
                extracted_metadata={"storage_policy": "RESTRICTED_LOCAL_ONLY"},
            ),
            Evidence(
                id=meta_only_ev_id,
                case_id=CASE_004_ID,
                file_name="meta_only.wav",
                file_path="metadata-only://meta_only.wav",
                file_type="AUDIO",
                extracted_metadata={"storage_tier": "METADATA_ONLY"},
            ),
            Evidence(
                id=bench_audio_id,
                case_id=CASE_004_ID,
                file_name="bench.wav",
                file_path="cases/bench.wav",
                file_type="AUDIO",
                extracted_metadata={},
            ),
            Evidence(
                id=priv_audio_id,
                case_id=priv_case_id,
                file_name="priv.wav",
                file_path="cases/priv.wav",
                file_type="AUDIO",
                extracted_metadata={},
            ),
            AudioAnalysis(
                id=analysis_id,
                evidence_id=bench_audio_id,
                case_id=CASE_004_ID,
                status="COMPLETED",
                requested_tasks=["transcribe"],
                signal_metrics={},
                transcript_segments=[],
                speaker_segments=[],
                speaker_embeddings={},
                audio_events=[],
                extracted_entities={},
                warnings=[],
            ),
            AudioCorrelation(
                id=corr_id,
                analysis_id=analysis_id,
                case_id=CASE_004_ID,
                source_evidence_id=bench_audio_id,
                correlation_method="KEYWORD_REFERENCE",
                summary="Test correlation",
                supporting_data={},
                confidence=0.5,
                verification_status="PENDING_REVIEW",
            ),
        ])
        await s.commit()

    async def _override_get_db():
        async with Session() as s:
            yield s

    prev = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    token = JWTService.create_access_token(subject=inv_id, claims={"role": UserRole.INVESTIGATOR.value})
    headers = {"Authorization": f"Bearer {token}"}

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Restricted audio rejected (stream & results)
            assert (await client.get(f"/api/audio/{restricted_ev_id}/stream", headers=headers)).status_code == 403
            assert (await client.get(f"/api/audio/{restricted_ev_id}/results", headers=headers)).status_code == 403

            # 2. Metadata-only audio rejected
            assert (await client.get(f"/api/audio/{meta_only_ev_id}/stream", headers=headers)).status_code == 403
            assert (await client.get(f"/api/audio/{meta_only_ev_id}/results", headers=headers)).status_code == 403

            # 3. Unauthorized investigator cannot trigger analysis on shared benchmark case
            assert (
                await client.post(
                    "/api/audio/analyze",
                    json={"evidence_id": bench_audio_id, "run_asr": True},
                    headers=headers,
                )
            ).status_code == 403

            # 4. Unauthorized investigator cannot review correlation on shared benchmark case
            assert (
                await client.post(
                    f"/api/audio/correlations/{corr_id}/review",
                    json={"status": "CONFIRMED", "reviewer_notes": "Attempt"},
                    headers=headers,
                )
            ).status_code == 403

            # 5. Speaker comparison rejects unauthorized second evidence ID & restricted ID
            assert (
                await client.post(
                    "/api/audio/compare-speakers",
                    json={"evidence_id_a": bench_audio_id, "evidence_id_b": priv_audio_id},
                    headers=headers,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/audio/compare-speakers",
                    json={"evidence_id_a": bench_audio_id, "evidence_id_b": restricted_ev_id},
                    headers=headers,
                )
            ).status_code == 403
    finally:
        if prev is not None:
            app.dependency_overrides[get_db] = prev
        else:
            app.dependency_overrides.pop(get_db, None)
        await engine.dispose()
