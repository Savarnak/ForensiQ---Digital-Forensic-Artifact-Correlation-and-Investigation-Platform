"""
Regression tests for ForensiQ Audit Trail branding & historical chain preservation.

Verifies:
1. Historical ARGUS_* audit actors remain immutable in DB and hash-chain verification passes.
2. Audit serialization exposes ForensiQ display_actor without mutating stored/hashed actor.
3. Newly created investigation/orchestration audit actors consistently identify ForensiQ.
4. CASE-003 historical audit trail & SHA-256 chain integrity remain intact via API.
"""
import uuid
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession

from app.core.auth import get_current_user
from app.core.database import Base, AsyncSessionLocal
from app.main import app
from app.models.audit import AuditEvent
from app.models.case import Case
from app.models.user import User, UserRole
from app.orchestrator.brain_graph import prepare_human_review_node
from app.orchestrator.lead_generator import human_review_node
from app.orchestrator.planner import understand_goal_node
from app.orchestrator.state import CaseState
from app.services.audit_service import AuditService
from app.services.investigation_service import InvestigationService

CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest.fixture
async def memory_db():
    engine = create_async_engine(TEST_DB_URL, future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


def test_format_display_actor_mappings():
    assert AuditService.format_display_actor("ARGUS_LANGGRAPH_ORCHESTRATOR") == (
        "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        True,
    )
    assert AuditService.format_display_actor("ARGUS_LANGGRAPH_BRAIN") == (
        "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        True,
    )
    assert AuditService.format_display_actor("ARGUS_SYSTEM") == ("FORENSIQ_SYSTEM", True)
    assert AuditService.format_display_actor("ARGUS_PLANNER_BRAIN") == ("FORENSIQ_PLANNER_BRAIN", True)
    assert AuditService.format_display_actor("ARGUS_EXECUTOR") == ("FORENSIQ_EXECUTOR", True)
    assert AuditService.format_display_actor("ARGUS_CUSTOM_AGENT") == ("FORENSIQ_CUSTOM_AGENT", True)
    assert AuditService.format_display_actor("FORENSIQ_LANGGRAPH_ORCHESTRATOR") == (
        "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        False,
    )
    assert AuditService.format_display_actor("investigator") == ("investigator", False)


@pytest.mark.asyncio
async def test_legacy_audit_record_preserved_and_chain_verifies(memory_db: AsyncSession):
    case_id = str(uuid.uuid4())
    memory_db.add(
        Case(
            id=case_id,
            case_number=f"CASE-{case_id[:8]}",
            title="Legacy Audit Test",
            description="Chain parity test",
        )
    )
    await memory_db.flush()

    legacy_evt = await AuditService.record_event(
        db=memory_db,
        case_id=case_id,
        event_type="INVESTIGATION_COMPLETED",
        actor="ARGUS_LANGGRAPH_ORCHESTRATOR",
        details={"findings": 3},
    )
    new_evt = await AuditService.record_event(
        db=memory_db,
        case_id=case_id,
        event_type="HUMAN_REVIEW_PREPARED",
        actor="FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        details={"leads": 5},
    )
    await memory_db.commit()

    verification = await AuditService.verify_case_chain(memory_db, case_id)
    assert verification["verified"] is True
    assert verification["chain_status"] == "VALID"
    assert verification["total_records"] == 2

    serialized_legacy = AuditService.serialize_event(legacy_evt, include_chain=True)
    assert serialized_legacy["actor"] == "ARGUS_LANGGRAPH_ORCHESTRATOR"
    assert serialized_legacy["display_actor"] == "FORENSIQ_LANGGRAPH_ORCHESTRATOR"
    assert serialized_legacy["is_legacy_actor"] is True
    assert serialized_legacy["current_hash"] == legacy_evt.current_hash

    serialized_new = AuditService.serialize_event(new_evt, include_chain=True)
    assert serialized_new["actor"] == "FORENSIQ_LANGGRAPH_ORCHESTRATOR"
    assert serialized_new["display_actor"] == "FORENSIQ_LANGGRAPH_ORCHESTRATOR"
    assert serialized_new["is_legacy_actor"] is False


@pytest.mark.asyncio
async def test_new_audit_generators_use_forensiq_actors(memory_db: AsyncSession):
    case_id = str(uuid.uuid4())
    memory_db.add(
        Case(
            id=case_id,
            case_number=f"CASE-{case_id[:8]}",
            title="New ForensiQ Run",
            description="Actor check",
        )
    )
    await memory_db.flush()

    run = await InvestigationService.create_investigation_run(db=memory_db, case_id=case_id)
    await memory_db.commit()
    assert run.case_id == case_id

    res = await memory_db.execute(select(AuditEvent).filter(AuditEvent.case_id == case_id))
    events = res.scalars().all()
    assert len(events) == 1
    assert events[0].actor == "FORENSIQ_SYSTEM"
    assert "ARGUS" not in events[0].actor

    state = CaseState(
        case_id=case_id,
        case_number=f"CASE-{case_id[:8]}",
        run_id=run.id,
        investigation_goal="Audit actor verification",
        proposed_leads=[{"id": "lead-1", "requires_human_review": True}],
    )
    state = await understand_goal_node(state)
    state = await human_review_node(state)
    state = await prepare_human_review_node(state)

    actors = [ev.get("actor", "") for ev in state.audit_events]
    assert "FORENSIQ_PLANNER_BRAIN" in actors
    assert "FORENSIQ_LANGGRAPH_ORCHESTRATOR" in actors
    assert all("ARGUS" not in a for a in actors)


@pytest.mark.asyncio
async def test_case003_audit_api_preserves_history_and_exposes_forensiq_display(tmp_path):
    """Isolated synthetic contract test verifying legacy unchained ARGUS_* + chained FORENSIQ_* audit records."""
    from datetime import datetime, timedelta
    from app.core.database import get_db

    db_path = tmp_path / "test_audit_branding_isolated.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    mock_admin = User(
        id="readonly-audit-verifier",
        username="audit_verifier",
        email="audit_verifier@forensiq.local",
        hashed_password="x",
        role=UserRole.ADMIN,
        is_active=True,
    )
    t0 = datetime(2026, 12, 1, 10, 0, 0)
    db_actors_by_id = {}

    async with session_factory() as db:
        db.add(mock_admin)
        db.add(Case(id=CASE_003_ID, case_number="CASE-AUDIT-SYNTH-003", title="Isolated Audit Branding Case"))
        await db.flush()

        # 2 legacy unchained ARGUS_* records
        for idx in range(2):
            ev = AuditEvent(
                id=f"legacy-ev-{idx}",
                case_id=CASE_003_ID,
                event_type="LEGACY_ACTION",
                actor="ARGUS_LANGGRAPH_ORCHESTRATOR" if idx == 0 else "ARGUS_SYSTEM",
                details={"synthetic": True, "idx": idx},
                timestamp=t0 + timedelta(seconds=idx),
                previous_hash=None,
                current_hash="",
                sequence_number=0,
            )
            db.add(ev)
            db_actors_by_id[ev.id] = ev.actor
        await db.flush()

        # 2 chained FORENSIQ_* records
        ev1 = await AuditService.record_event(
            db=db,
            case_id=CASE_003_ID,
            event_type="INVESTIGATION_STARTED",
            actor="FORENSIQ_SYSTEM",
            details={"step": 1},
            timestamp=t0 + timedelta(seconds=10),
        )
        ev2 = await AuditService.record_event(
            db=db,
            case_id=CASE_003_ID,
            event_type="INVESTIGATION_COMPLETED",
            actor="FORENSIQ_LANGGRAPH_ORCHESTRATOR",
            details={"step": 2},
            timestamp=t0 + timedelta(seconds=20),
        )
        db_actors_by_id[ev1.id] = ev1.actor
        db_actors_by_id[ev2.id] = ev2.actor
        await db.commit()

    async def _override_get_db():
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: mock_admin
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            verify_res = await client.get(f"/api/cases/{CASE_003_ID}/audit/verify")
            assert verify_res.status_code == 200
            verify_data = verify_res.json()
            assert verify_data["total_records"] == 4
            assert verify_data["legacy_unchained_records"] == 2
            assert verify_data["chained_records"] == 2
            assert verify_data["valid_chained_records"] == 2
            assert verify_data["sequence_errors"] == 0
            assert verify_data["linkage_errors"] == 0
            assert verify_data["hash_mismatches"] == 0
            assert verify_data["chain_status"] == "PARTIALLY_VERIFIED_LEGACY"
            assert verify_data["verified"] is True
            assert len(verify_data["limitations"]) >= 1

            audit_res = await client.get(f"/api/cases/{CASE_003_ID}/audit")
            assert audit_res.status_code == 200
            events = audit_res.json()
            assert len(events) == 4
            legacy_count = 0
            for ev in events:
                assert ev["actor"] == db_actors_by_id[ev["id"]]
                assert "display_actor" in ev
                assert "ARGUS" not in ev["display_actor"]
                if ev["actor"].startswith("ARGUS_"):
                    legacy_count += 1
                    assert ev["is_legacy_actor"] is True
                    assert ev["display_actor"].startswith("FORENSIQ_")
            assert legacy_count == 2
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_audit_verification_semantics_and_tampering_scenarios(memory_db: AsyncSession):
    """Covers pure valid chain, legacy-only, legacy+valid chain, modified details, broken link, gap, and reordering."""
    from datetime import datetime, timedelta

    # 1. Pure valid chained records
    cid_valid = str(uuid.uuid4())
    memory_db.add(Case(id=cid_valid, case_number=f"CASE-{cid_valid[:8]}", title="Pure Valid Chain"))
    await memory_db.flush()
    await AuditService.record_event(memory_db, cid_valid, "E1", "FORENSIQ_SYSTEM", {"k": 1})
    await AuditService.record_event(memory_db, cid_valid, "E2", "FORENSIQ_SYSTEM", {"k": 2})
    await memory_db.commit()

    r_valid = await AuditService.verify_case_chain(memory_db, cid_valid)
    assert r_valid["chain_status"] == "VALID"
    assert r_valid["verified"] is True
    assert r_valid["total_records"] == 2
    assert r_valid["legacy_unchained_records"] == 0
    assert r_valid["chained_records"] == 2
    assert r_valid["valid_chained_records"] == 2
    assert r_valid["sequence_errors"] == 0
    assert r_valid["linkage_errors"] == 0
    assert r_valid["hash_mismatches"] == 0

    # 2. Legacy unchained records only (not labeled tampered)
    cid_leg = str(uuid.uuid4())
    memory_db.add(Case(id=cid_leg, case_number=f"CASE-{cid_leg[:8]}", title="Legacy Only"))
    await memory_db.flush()
    memory_db.add_all([
        AuditEvent(case_id=cid_leg, sequence_number=0, event_type="OLD_1", actor="testu", details={}, previous_hash=None, current_hash=""),
        AuditEvent(case_id=cid_leg, sequence_number=0, event_type="OLD_2", actor="testu", details={}, previous_hash=None, current_hash=""),
    ])
    await memory_db.commit()

    r_leg = await AuditService.verify_case_chain(memory_db, cid_leg)
    assert r_leg["chain_status"] == "LEGACY_UNCHAINED"
    assert r_leg["verified"] is False
    assert r_leg["total_records"] == 2
    assert r_leg["legacy_unchained_records"] == 2
    assert r_leg["chained_records"] == 0
    assert r_leg["valid_chained_records"] == 0
    assert r_leg["hash_mismatches"] == 0
    assert "not tampered" in r_leg["message"].lower()
    assert len(r_leg["limitations"]) >= 1

    # 3. Legacy unchained followed by valid chain
    cid_mix = str(uuid.uuid4())
    memory_db.add(Case(id=cid_mix, case_number=f"CASE-{cid_mix[:8]}", title="Legacy Plus Valid"))
    await memory_db.flush()
    base_ts = datetime(2026, 11, 27, 10, 0, 0)
    memory_db.add_all([
        AuditEvent(case_id=cid_mix, sequence_number=0, event_type="OLD_1", actor="testu", details={}, timestamp=base_ts, previous_hash=None, current_hash=""),
        AuditEvent(case_id=cid_mix, sequence_number=0, event_type="OLD_2", actor="testu", details={}, timestamp=base_ts + timedelta(seconds=5), previous_hash=None, current_hash=""),
    ])
    await memory_db.flush()
    await AuditService.record_event(memory_db, cid_mix, "NEW_1", "FORENSIQ_SYSTEM", {"step": 1}, timestamp=base_ts + timedelta(days=5))
    await AuditService.record_event(memory_db, cid_mix, "NEW_2", "FORENSIQ_SYSTEM", {"step": 2}, timestamp=base_ts + timedelta(days=5, seconds=10))
    await memory_db.commit()

    r_mix = await AuditService.verify_case_chain(memory_db, cid_mix)
    assert r_mix["chain_status"] == "PARTIALLY_VERIFIED_LEGACY"
    assert r_mix["verified"] is True
    assert r_mix["total_records"] == 4
    assert r_mix["legacy_unchained_records"] == 2
    assert r_mix["chained_records"] == 2
    assert r_mix["valid_chained_records"] == 2
    assert r_mix["sequence_errors"] == 0
    assert r_mix["linkage_errors"] == 0
    assert r_mix["hash_mismatches"] == 0

    # 4. Deliberately modified event detail in legacy+chained case must fail as CORRUPTED
    cid_mod = str(uuid.uuid4())
    memory_db.add(Case(id=cid_mod, case_number=f"CASE-{cid_mod[:8]}", title="Modified Detail"))
    await memory_db.flush()
    memory_db.add(AuditEvent(case_id=cid_mod, sequence_number=0, event_type="OLD", actor="testu", details={}, previous_hash=None, current_hash=""))
    await memory_db.flush()
    await AuditService.record_event(memory_db, cid_mod, "STEP_1", "FORENSIQ_SYSTEM", {"ok": True})
    ev_m2 = await AuditService.record_event(memory_db, cid_mod, "STEP_2", "FORENSIQ_SYSTEM", {"ok": True})
    await memory_db.commit()
    ev_m2.details = {"ok": False, "tampered": True}
    await memory_db.commit()

    r_mod = await AuditService.verify_case_chain(memory_db, cid_mod)
    assert r_mod["chain_status"] == "CORRUPTED"
    assert r_mod["verified"] is False
    assert r_mod["hash_mismatches"] == 1
    assert r_mod["valid_chained_records"] == 1

    # 5. Broken previous_hash
    cid_link = str(uuid.uuid4())
    memory_db.add(Case(id=cid_link, case_number=f"CASE-{cid_link[:8]}", title="Broken Link"))
    await memory_db.flush()
    await AuditService.record_event(memory_db, cid_link, "STEP_1", "FORENSIQ_SYSTEM", {})
    ev_l2 = await AuditService.record_event(memory_db, cid_link, "STEP_2", "FORENSIQ_SYSTEM", {})
    await memory_db.commit()
    ev_l2.previous_hash = "f" * 64
    await memory_db.commit()

    r_link = await AuditService.verify_case_chain(memory_db, cid_link)
    assert r_link["chain_status"] == "CORRUPTED"
    assert r_link["verified"] is False
    assert r_link["linkage_errors"] >= 1
    assert r_link["hash_mismatches"] >= 1

    # 6. Missing sequence number (gap [1, 3])
    cid_gap = str(uuid.uuid4())
    memory_db.add(Case(id=cid_gap, case_number=f"CASE-{cid_gap[:8]}", title="Missing Seq"))
    await memory_db.flush()
    await AuditService.record_event(memory_db, cid_gap, "STEP_1", "FORENSIQ_SYSTEM", {})
    ev_g2 = await AuditService.record_event(memory_db, cid_gap, "STEP_2", "FORENSIQ_SYSTEM", {})
    await AuditService.record_event(memory_db, cid_gap, "STEP_3", "FORENSIQ_SYSTEM", {})
    await memory_db.commit()
    await memory_db.delete(ev_g2)
    await memory_db.commit()

    r_gap = await AuditService.verify_case_chain(memory_db, cid_gap)
    assert r_gap["chain_status"] == "CORRUPTED"
    assert r_gap["verified"] is False
    assert r_gap["sequence_errors"] == 1
    assert r_gap["linkage_errors"] == 1

    # 7. Reordered record (swap sequence numbers 1 and 2)
    cid_reord = str(uuid.uuid4())
    memory_db.add(Case(id=cid_reord, case_number=f"CASE-{cid_reord[:8]}", title="Reordered"))
    await memory_db.flush()
    ev_r1 = await AuditService.record_event(memory_db, cid_reord, "FIRST", "FORENSIQ_SYSTEM", {})
    ev_r2 = await AuditService.record_event(memory_db, cid_reord, "SECOND", "FORENSIQ_SYSTEM", {})
    await memory_db.commit()
    ev_r1.sequence_number = 2
    ev_r2.sequence_number = 1
    await memory_db.commit()

    r_reord = await AuditService.verify_case_chain(memory_db, cid_reord)
    assert r_reord["chain_status"] == "CORRUPTED"
    assert r_reord["verified"] is False
    assert r_reord["hash_mismatches"] == 2
    assert r_reord["linkage_errors"] >= 1
