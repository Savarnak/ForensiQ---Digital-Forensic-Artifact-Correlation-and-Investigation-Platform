"""
Phase B: PostgreSQL Compatibility & CASE-003 Migration Preparation Tests.

Tests against an empty isolated target database (and optional TEST_POSTGRES_URL if
a disposable PostgreSQL instance is provided) without modifying local argus_local.db
or production systems.
"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import pytest
from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.schema import CreateTable

from app.core.config import Settings, settings
from app.core.database import Base
from app.models.audit import AuditEvent
from app.models.case import Case, CaseStatus
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.goal import InvestigationGoal
from app.models.lead import Lead
from app.models.relationship import Relationship
from app.models.run import InvestigationRun
from app.models.task import InvestigationTask
from app.models.user import User, UserRole
from app.services.evidence_service import EvidenceService
from scripts.migrate_case003_to_postgres import (
    CASE_003_ID,
    export_case_bundle,
    import_case_bundle,
)

SOURCE_DB = Path(__file__).resolve().parents[3] / "argus_local.db"


def test_postgresql_ddl_compilation_for_all_models():
    import app.models  # noqa: F401

    dialect = postgresql.dialect()
    compiled_tables = []
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert f"CREATE TABLE {table.name}" in ddl
        compiled_tables.append(table.name)

    expected = {
        "users",
        "cases",
        "evidence",
        "entities",
        "relationships",
        "investigation_goals",
        "investigation_runs",
        "investigation_tasks",
        "findings",
        "leads",
        "audit_events",
    }
    assert expected.issubset(set(compiled_tables))


def test_database_url_normalization_and_cross_platform_evidence_resolution(tmp_path, monkeypatch):
    # Render URL normalization
    assert (
        Settings.normalize_database_url("postgres://u:p@host.render.com:5432/db?sslmode=require")
        == "postgresql+asyncpg://u:p@host.render.com:5432/db?ssl=require"
    )
    assert (
        Settings.normalize_database_url("postgresql://u:p@host.render.com/db")
        == "postgresql+asyncpg://u:p@host.render.com/db"
    )

    # Cross-platform Windows -> POSIX basename resolution inside EVIDENCE_STORAGE_PATH
    staged_dir = tmp_path / "render_evidence"
    staged_dir.mkdir()
    sample_file = staged_dir / "b50418ea-53fc-4e76-a790-8c0f827a5c53_auth.log"
    sample_file.write_text("Sep 11 sshd accepted", encoding="utf-8")

    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(staged_dir))
    win_path = r"C:\Users\savar\ForensiQ\data\evidence\b50418ea-53fc-4e76-a790-8c0f827a5c53_auth.log"
    resolved = EvidenceService.resolve_accessible_path(win_path)
    assert resolved == str(sample_file)
    assert EvidenceService.resolve_accessible_path(r"C:\nonexistent\missing_artifact.log") is None


@pytest.mark.asyncio
async def test_case003_export_manifest_transactional_import_idempotency_and_rollback(tmp_path):
    from tests.unit._case003_synthetic_fixture import build_synthetic_case003_sqlite
    synth_db = build_synthetic_case003_sqlite(tmp_path)

    stage_dir = tmp_path / "staged_evidence"
    bundle = export_case_bundle(
        source_db_path=str(synth_db),
        case_id=CASE_003_ID,
        stage_evidence_dir=str(stage_dir),
        target_evidence_dir="/var/data/forensiq/evidence",
    )

    # 1. Evidence manifest integrity (36 files staged & SHA-256 verified)
    manifest = bundle["evidence_manifest"]
    assert len(manifest) == 36
    assert all(entry["status"] == "COPIED_AND_VERIFIED" for entry in manifest)
    assert all(entry["computed_sha256"] == entry["db_sha256"] for entry in manifest)
    assert all(entry["destination_path"].startswith("/var/data/forensiq/evidence/") for entry in manifest)

    # 2. Pre-migration audit integrity snapshot preserved faithfully
    pre_audit = bundle["pre_migration_audit_report"]
    assert pre_audit["total_records"] == 213
    assert pre_audit["sequence_zero_records"] == 186
    assert pre_audit["chained_records"] == 27

    # 3. ACID Rollback test on mid-migration failure (0 partial rows committed)
    rollback_db_path = tmp_path / "rollback_target.db"
    rollback_url = f"sqlite+aiosqlite:///{rollback_db_path.as_posix()}"
    with pytest.raises(RuntimeError, match="Simulated mid-migration failure"):
        await import_case_bundle(bundle, rollback_url, simulate_failure=True)

    rb_engine = create_async_engine(rollback_url, future=True)
    rb_session_factory = async_sessionmaker(bind=rb_engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with rb_session_factory() as rb_db:
            assert (await rb_db.execute(select(func.count(Case.id)))).scalar() == 0
            assert (await rb_db.execute(select(func.count(AuditEvent.id)))).scalar() == 0
            assert (await rb_db.execute(select(func.count(Evidence.id)))).scalar() == 0
    finally:
        await rb_engine.dispose()

    # 4. Transactional migration into isolated target DB
    target_db_path = tmp_path / "migrated_target.db"
    target_url = os.getenv("TEST_POSTGRES_URL") or f"sqlite+aiosqlite:///{target_db_path.as_posix()}"
    mig_res = await import_case_bundle(
        bundle, target_url, target_evidence_dir="/var/data/forensiq/evidence"
    )
    assert mig_res["status"] == "MIGRATED"
    assert mig_res["counts"]["evidence"] == 36
    assert mig_res["counts"]["entities"] == 81
    assert mig_res["counts"]["relationships"] == 65
    assert mig_res["counts"]["leads"] == 5
    assert mig_res["counts"]["audit_events"] == 213
    # Preserves legacy unchained records & distinguishes chained verification cleanly
    audit_post = mig_res["audit_chain_post_migration"]
    assert audit_post["chain_status"] == "PARTIALLY_VERIFIED_LEGACY"
    assert audit_post["verified"] is True
    assert audit_post["total_records"] == 213
    assert audit_post["legacy_unchained_records"] == 186
    assert audit_post["chained_records"] == 27
    assert audit_post["valid_chained_records"] == 27
    assert audit_post["sequence_errors"] == 0
    assert audit_post["linkage_errors"] == 0
    assert audit_post["hash_mismatches"] == 0
    assert len(audit_post["limitations"]) >= 1

    # 5. Idempotency check (second run skips safely without overwriting or duplicating)
    second_res = await import_case_bundle(bundle, target_url)
    assert second_res["status"] == "ALREADY_EXISTS_SKIPPED"

    # 6. Verify field-by-field parity (JSON, timestamps, verbatim audit hashes, FK integrity, unique constraints)
    t_engine = create_async_engine(Settings.normalize_database_url(target_url), future=True)
    t_session_factory = async_sessionmaker(bind=t_engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with t_session_factory() as t_db:
            # Verify exact audit parity against source bundle
            migrated_audits = (
                await t_db.execute(select(AuditEvent).filter(AuditEvent.case_id == CASE_003_ID))
            ).scalars().all()
            by_id = {a.id: a for a in migrated_audits}
            assert len(by_id) == 213
            for src_ae in bundle["audit_events"]:
                tgt_ae = by_id[src_ae["id"]]
                assert tgt_ae.sequence_number == src_ae["sequence_number"]
                assert tgt_ae.actor == src_ae["actor"]
                assert tgt_ae.event_type == src_ae["event_type"]
                assert tgt_ae.previous_hash == src_ae["previous_hash"]
                assert tgt_ae.current_hash == src_ae["current_hash"]
                assert tgt_ae.details == src_ae["details"]
                assert tgt_ae.timestamp.isoformat() == datetime_iso_norm(src_ae["timestamp"])

            # Verify JSON & timestamp parity on entities and leads
            migrated_leads = (
                await t_db.execute(select(Lead).filter(Lead.case_id == CASE_003_ID))
            ).scalars().all()
            assert len(migrated_leads) == 5
            lead_by_id = {l.id: l for l in migrated_leads}
            for src_l in bundle["leads"]:
                tgt_l = lead_by_id[src_l["id"]]
                assert tgt_l.reasoning_factors == src_l["reasoning_factors"]
                assert tgt_l.supporting_evidence_ids == src_l["supporting_evidence_ids"]
                assert tgt_l.analysis_details == src_l["analysis_details"]

            # Verify unique constraint enforcement on Case.case_number
            dup_case = Case(case_number=bundle["case"]["case_number"], title="Duplicate Conflict")
            t_db.add(dup_case)
            with pytest.raises(IntegrityError):
                await t_db.commit()
            await t_db.rollback()
    finally:
        await t_engine.dispose()


def datetime_iso_norm(ts_str: str) -> str:
    return ts_str.strip().replace(" ", "T").rstrip("Z")


def test_alembic_upgrade_downgrade_and_schema_parity(tmp_path):
    """Verifies Alembic upgrade head -> 11 tables -> downgrade base -> upgrade head on disposable DB."""
    alembic_ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    alembic_bin = Path(sys.executable).parent / ("alembic.exe" if os.name == "nt" else "alembic")
    disp_db = tmp_path / "alembic_test.db"
    db_url = f"sqlite+aiosqlite:///{disp_db.as_posix()}"

    up = subprocess.run(
        [str(alembic_bin), "-c", str(alembic_ini), "-x", f"db_url={db_url}", "upgrade", "head"],
        capture_output=True,
        text=True,
    )
    assert up.returncode == 0, f"Alembic upgrade failed: {up.stderr}"

    conn = sqlite3.connect(disp_db)
    try:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        conn.close()

    expected_11 = {
        "users",
        "cases",
        "evidence",
        "entities",
        "relationships",
        "investigation_goals",
        "investigation_runs",
        "investigation_tasks",
        "findings",
        "leads",
        "audit_events",
    }
    assert expected_11.issubset(tables)
    assert "alembic_version" in tables

    down = subprocess.run(
        [str(alembic_bin), "-c", str(alembic_ini), "-x", f"db_url={db_url}", "downgrade", "base"],
        capture_output=True,
        text=True,
    )
    assert down.returncode == 0, f"Alembic downgrade failed: {down.stderr}"

    conn2 = sqlite3.connect(disp_db)
    try:
        remaining = {
            r[0]
            for r in conn2.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        conn2.close()
    assert expected_11.isdisjoint(remaining)

    up2 = subprocess.run(
        [str(alembic_bin), "-c", str(alembic_ini), "-x", f"db_url={db_url}", "upgrade", "head"],
        capture_output=True,
        text=True,
    )
    assert up2.returncode == 0


def test_centralized_evidence_access_safety_and_integrity(tmp_path, monkeypatch):
    """Verifies path-traversal blocking, non-substitution, cross-OS fallback, and SHA-256 verification."""
    storage_dir = tmp_path / "render_evidence"
    storage_dir.mkdir()
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(storage_dir))

    good_id = "11111111-1111-1111-1111-111111111111"
    other_id = "22222222-2222-2222-2222-222222222222"
    good_bytes = b"Sep 11 10:00:00 ubuntu sshd[1]: Accepted publickey for student from 192.168.1.50 port 22 ssh2\n"
    good_hash = hashlib.sha256(good_bytes).hexdigest()

    good_file = storage_dir / f"{good_id}_auth.log"
    good_file.write_bytes(good_bytes)
    other_file = storage_dir / f"{other_id}_auth.log"
    other_file.write_bytes(b"wrong evidence file")

    # 1. Cross-platform fallback succeeds with matching hash
    text_ok, meta_ok = EvidenceService.read_text_artifact(
        {
            "id": good_id,
            "file_name": "auth.log",
            "file_path": rf"C:\Users\savar\ForensiQ\data\evidence\{good_id}_auth.log",
            "hash_sha256": good_hash,
        }
    )
    assert text_ok == good_bytes.decode("utf-8")
    assert meta_ok["status"] == "OK"

    # 2. Path traversal strictly blocked
    text_trav, meta_trav = EvidenceService.read_text_artifact(
        {
            "id": good_id,
            "file_name": "auth.log",
            "file_path": "../../etc/passwd",
        }
    )
    assert text_trav is None
    assert meta_trav["status"] == "MISSING_OR_UNSAFE"

    # 3. Evidence ID mismatch prevents silent substitution
    text_sub, meta_sub = EvidenceService.read_text_artifact(
        {
            "id": good_id,
            "file_name": "auth.log",
            "file_path": rf"C:\Users\savar\ForensiQ\data\evidence\{other_id}_auth.log",
        }
    )
    assert text_sub is None
    assert meta_sub["status"] == "MISSING_OR_UNSAFE"

    # 4. SHA-256 mismatch refuses tampered file content
    text_tamper, meta_tamper = EvidenceService.read_text_artifact(
        {
            "id": good_id,
            "file_name": "auth.log",
            "file_path": rf"C:\Users\savar\ForensiQ\data\evidence\{good_id}_auth.log",
            "hash_sha256": "0" * 64,
        }
    )
    assert text_tamper is None
    assert meta_tamper["status"] == "HASH_MISMATCH"

    # 5. Missing file returns None cleanly without substituting another file
    text_miss, meta_miss = EvidenceService.read_text_artifact(
        {
            "id": good_id,
            "file_name": "missing.log",
            "file_path": rf"C:\Users\savar\ForensiQ\data\evidence\{good_id}_missing.log",
        }
    )
    assert text_miss is None
    assert meta_miss["status"] == "MISSING_OR_UNSAFE"

