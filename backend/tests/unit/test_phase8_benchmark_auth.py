"""
Phase 8 Benchmark Authorization Hardening & Read-Only Activation Regression Tests.

Uses strictly isolated temporary SQLite databases (never argus_local.db or production Neon).
Covers:
- Unassigned official benchmark cases (Case 003 & Case 004):
  * Shared read access allowed for ADMIN, INVESTIGATOR, REVIEWER.
  * Write access (require_investigator_ownership=True) DENIED (HTTP 403) for non-owner
    INVESTIGATOR and REVIEWER — fixes the legacy unassigned-case bypass.
  * Write access ALLOWED for ADMIN and explicit owner.
- Non-benchmark unassigned legacy cases:
  * Read allowed; write DENIED (HTTP 403) for non-admin.
- Repeated read-only activation of Case 003 never mutates assigned_investigator_id.
- Cross-case private investigation isolation enforced.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.api.cases import activate_benchmark_case_003, activate_benchmark_case_004
from app.core.database import Base
from app.models.case import Case, CaseStatus
from app.models.evidence import Evidence
from app.models.user import User, UserRole
from app.parsers.dispatcher import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    CASE_004_NUMBER,
    CASE_004_UUID,
    CASE_PROFILE_LINUX_003,
    CASE_PROFILE_WINDOWS_004,
)
from app.services.authorization_service import AuthorizationService


def test_benchmark_unassigned_write_protection_and_shared_read(tmp_path: Path) -> None:
    async def _run() -> None:
        db_file = tmp_path / "auth_hardening.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", future=True)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

        async with sf() as db:
            admin = User(id="u-adm", username="adm", email="adm@t.test", hashed_password="x", role=UserRole.ADMIN, is_active=True)
            inv1 = User(id="u-i1", username="inv1", email="i1@t.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            inv2 = User(id="u-i2", username="inv2", email="i2@t.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            rev = User(id="u-rev", username="rev", email="rev@t.test", hashed_password="x", role=UserRole.REVIEWER, is_active=True)
            db.add_all([admin, inv1, inv2, rev])
            await db.flush()

            # Both benchmarks unassigned (mirrors live Case 004 state)
            c3 = Case(id=CASE_003_UUID, case_number=CASE_003_NUMBER, case_profile=CASE_PROFILE_LINUX_003, title="C3", status=CaseStatus.ACTIVE)
            c4 = Case(id=CASE_004_UUID, case_number=CASE_004_NUMBER, case_profile=CASE_PROFILE_WINDOWS_004, title="C4", status=CaseStatus.ACTIVE)
            legacy = Case(id="c-legacy", case_number="CASE-LEGACY-001", title="Legacy Unassigned", status=CaseStatus.ACTIVE)
            priv = Case(id="c-priv", case_number="CASE-PRIV-001", title="Private", status=CaseStatus.ACTIVE, assigned_investigator_id=inv1.id, created_by_id=inv1.id)
            db.add_all([c3, c4, legacy, priv])
            await db.flush()
            db.add(Evidence(
                id="ev-c4-1", case_id=CASE_004_UUID, file_name="interception",
                file_path=f"cases/{CASE_004_UUID}/evidence/ev-c4-1_interception",
                file_type="PCAP_CAPTURE", hash_sha256="a" * 64, file_size_bytes="100",
                extracted_metadata={},
            ))
            await db.commit()

            # 1. Shared read allowed for all authenticated roles on benchmarks
            for actor in (admin, inv1, inv2, rev):
                assert (await AuthorizationService.get_authorized_case(db, CASE_003_UUID, actor, require_investigator_ownership=False)).id == CASE_003_UUID
                assert (await AuthorizationService.get_authorized_case(db, CASE_004_UUID, actor, require_investigator_ownership=False)).id == CASE_004_UUID

            # 2. Protected write DENIED (403) for non-admin on unassigned benchmarks
            for actor in (inv1, inv2, rev):
                with pytest.raises(HTTPException) as exc3:
                    await AuthorizationService.get_authorized_case(db, CASE_003_UUID, actor, require_investigator_ownership=True)
                assert exc3.value.status_code == 403
                with pytest.raises(HTTPException) as exc4:
                    await AuthorizationService.get_authorized_case(db, CASE_004_UUID, actor, require_investigator_ownership=True)
                assert exc4.value.status_code == 403
                # Evidence write protection inherits from parent case
                with pytest.raises(HTTPException) as exc_ev:
                    await AuthorizationService.get_authorized_evidence(db, "ev-c4-1", actor, require_investigator_ownership=True)
                assert exc_ev.value.status_code == 403

            # 3. ADMIN write ALLOWED on both benchmarks
            assert (await AuthorizationService.get_authorized_case(db, CASE_003_UUID, admin, require_investigator_ownership=True)).id == CASE_003_UUID
            assert (await AuthorizationService.get_authorized_case(db, CASE_004_UUID, admin, require_investigator_ownership=True)).id == CASE_004_UUID

            # 4. Non-benchmark unassigned legacy case: read allowed, write denied for non-admin
            assert (await AuthorizationService.get_authorized_case(db, "c-legacy", inv1, require_investigator_ownership=False)).id == "c-legacy"
            with pytest.raises(HTTPException) as exc_leg:
                await AuthorizationService.get_authorized_case(db, "c-legacy", inv1, require_investigator_ownership=True)
            assert exc_leg.value.status_code == 403
            assert (await AuthorizationService.get_authorized_case(db, "c-legacy", admin, require_investigator_ownership=True)).id == "c-legacy"

            # 5. Activating Case 003 / Case 004 never mutates ownership
            await activate_benchmark_case_003(current_user=inv1, db=db)
            await activate_benchmark_case_004(current_user=inv2, db=db)
            await db.refresh(c3)
            await db.refresh(c4)
            assert c3.assigned_investigator_id is None
            assert c4.assigned_investigator_id is None

            # 6. Cross-case private isolation
            assert (await AuthorizationService.get_authorized_case(db, "c-priv", inv1, require_investigator_ownership=True)).id == "c-priv"
            with pytest.raises(HTTPException) as exc_priv:
                await AuthorizationService.get_authorized_case(db, "c-priv", inv2, require_investigator_ownership=False)
            assert exc_priv.value.status_code == 403

        await engine.dispose()

    asyncio.run(_run())


def test_benchmark_lead_and_anomaly_review_authorization(tmp_path: Path) -> None:
    async def _run() -> None:
        from app.api.anomalies import AnomalyReviewRequest, review_case_anomaly
        from app.api.leads import HumanReviewPayload, approve_lead, reject_lead, request_analysis_lead
        from app.models.audit import AuditEvent
        from app.models.lead import Lead, LeadStatus
        from sqlalchemy.future import select

        db_file = tmp_path / "lead_anom_auth.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", future=True)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

        async with sf() as db:
            admin = User(id="u-adm", username="adm", email="adm@t.test", hashed_password="x", role=UserRole.ADMIN, is_active=True)
            inv1 = User(id="u-i1", username="inv1", email="i1@t.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            inv2 = User(id="u-i2", username="inv2", email="i2@t.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            rev = User(id="u-rev", username="rev", email="rev@t.test", hashed_password="x", role=UserRole.REVIEWER, is_active=True)
            db.add_all([admin, inv1, inv2, rev])
            await db.flush()

            c4 = Case(id=CASE_004_UUID, case_number=CASE_004_NUMBER, case_profile=CASE_PROFILE_WINDOWS_004, title="C4", status=CaseStatus.ACTIVE)
            priv = Case(id="c-priv", case_number="CASE-PRIV-002", title="Private", status=CaseStatus.ACTIVE, assigned_investigator_id=inv1.id, created_by_id=inv1.id)
            db.add_all([c4, priv])
            await db.flush()

            lead_c4 = Lead(
                id="WLEAD-TEST-1", case_id=CASE_004_UUID, title="Shared Lead",
                summary="Shared benchmark lead", status=LeadStatus.PENDING_REVIEW, confidence=0.6,
                supporting_evidence_ids=[], supporting_findings=[], reasoning_factors=[],
                reasoning_chain=[], next_recommended_actions=[],
            )
            lead_priv = Lead(
                id="LEAD-PRIV-1", case_id="c-priv", title="Private Lead",
                summary="Private case lead", status=LeadStatus.PENDING_REVIEW, confidence=0.7,
                supporting_evidence_ids=[], supporting_findings=[], reasoning_factors=[],
                reasoning_chain=[], next_recommended_actions=[],
            )
            db.add_all([lead_c4, lead_priv])
            await db.commit()

            payload = HumanReviewPayload(reason="Test review")
            anom_req = AnomalyReviewRequest(action="CONFIRM_OBSERVATION", notes="Test")

            # Investigator and Reviewer MUST get 403 on shared benchmark lead & anomaly mutations
            for actor in (inv1, rev):
                with pytest.raises(HTTPException) as exc:
                    await request_analysis_lead("WLEAD-TEST-1", payload, current_user=actor, db=db)
                assert exc.value.status_code == 403
                with pytest.raises(HTTPException) as exc_a:
                    await approve_lead("WLEAD-TEST-1", payload, current_user=actor, db=db)
                assert exc_a.value.status_code == 403
                with pytest.raises(HTTPException) as exc_r:
                    await reject_lead("WLEAD-TEST-1", payload, current_user=actor, db=db)
                assert exc_r.value.status_code == 403
                with pytest.raises(HTTPException) as exc_an:
                    await review_case_anomaly(CASE_004_UUID, "WANOM-EXT-07063CA0", anom_req, current_user=actor, db=db)
                assert exc_an.value.status_code == 403

            # Shared benchmark lead remains untouched
            await db.refresh(lead_c4)
            assert lead_c4.status == LeadStatus.PENDING_REVIEW
            assert lead_c4.reviewed_by is None

            # Cross-case investigator denied on private case lead
            with pytest.raises(HTTPException) as exc_x:
                await request_analysis_lead("LEAD-PRIV-1", payload, current_user=inv2, db=db)
            assert exc_x.value.status_code == 403

            # Owner investigator allowed to request analysis on their own private case
            res_priv = await request_analysis_lead("LEAD-PRIV-1", payload, current_user=inv1, db=db)
            assert res_priv.status == "NEEDS_MORE_ANALYSIS"

            # Admin allowed on shared benchmark lead & anomaly review (and audit recorded cleanly)
            res_adm = await request_analysis_lead("WLEAD-TEST-1", payload, current_user=admin, db=db)
            assert res_adm.status == "NEEDS_MORE_ANALYSIS"
            res_an = await review_case_anomaly(CASE_004_UUID, "WANOM-EXT-07063CA0", anom_req, current_user=admin, db=db)
            assert res_an["updated_status"] == "CONFIRMED_OBSERVATION"

            audit_rows = (await db.execute(select(AuditEvent).filter(AuditEvent.case_id == CASE_004_UUID))).scalars().all()
            ev_types = {r.event_type for r in audit_rows}
            assert "LEAD_NEEDS_MORE_ANALYSIS" in ev_types
            assert "ANOMALY_HUMAN_REVIEW" in ev_types

        await engine.dispose()

    asyncio.run(_run())
