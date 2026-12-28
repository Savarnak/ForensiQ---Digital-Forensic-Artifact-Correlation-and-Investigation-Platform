"""
Phase 7B Preflight Verification Tests (Strictly Isolated).

Verifies:
1. Complete Case 004 ingestion workflow (181 mock S3 objects, 1,024 Evidence rows,
   429 Entities, 402 Relationships, categorized timeline events, anomalies, leads,
   InvestigationRun, InvestigationTask telemetry, operation journal, idempotency,
   and transactional rollback).
2. Explicit METADATA_ONLY_NOT_UPLOADED guard across EvidenceService & WindowsEvidenceAdapter.
3. Reproducible isolated Case 003 fixtures validating the exact contracts of the 6
   legacy tests that failed due to unseeded argus_local.db (without altering those tests).
4. Offline PostgreSQL DDL rendering for Alembic migration 0003_add_case_profile_column.
5. Preflight script env check never leaks secret values.

Never accesses argus_local.db, production Neon PostgreSQL, or production Neon S3.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict
import uuid

import jwt
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import settings
from app.core.database import Base
from app.core.jwt import JWTService
from app.core.security import PasswordSecurity
from app.models.audit import AuditEvent
from app.models.case import Case, CaseStatus
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.relationship import Relationship
from app.models.run import InvestigationRun
from app.models.task import InvestigationTask
from app.models.user import User, UserRole
from app.parsers.dispatcher import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    CASE_004_NUMBER,
    CASE_004_UUID,
    CASE_PROFILE_LINUX_003,
    CASE_PROFILE_WINDOWS_004,
)
from app.services.evidence_service import EvidenceService
from app.services.windows_evidence_adapter import WindowsEvidenceAdapter
from scripts.ingest_case004_schardt import (
    _new_journal,
    ingest_case004_to_db,
    upload_cloud_manifest_to_s3,
)
from scripts.migrate_case003_to_postgres import (
    export_case_bundle,
    import_case_bundle,
    upload_manifest_to_s3,
)
from scripts.preflight_phase7b import check_env_presence


from botocore.exceptions import ClientError


def _not_found_error(code: str = "404") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "Not Found"}}, "HeadObject")


class _FakeS3:
    def __init__(self) -> None:
        self.objects: Dict[str, bytes] = {}

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        if Key not in self.objects:
            raise _not_found_error("404")
        return {"ContentLength": len(self.objects[Key])}

    def put_object(self, Bucket: str, Key: str, Body: Any, ContentType: str = "application/octet-stream") -> Dict[str, Any]:
        self.objects[Key] = Body.read() if hasattr(Body, "read") else bytes(Body)
        return {"ETag": "etag"}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        if Key not in self.objects:
            raise _not_found_error("NoSuchKey")
        return {"Body": io.BytesIO(self.objects[Key])}


def test_metadata_only_evidence_cannot_be_downloaded_or_parsed() -> None:
    meta_ev = {
        "id": "meta-ev-1",
        "case_id": CASE_004_UUID,
        "file_name": "payload.exe",
        "file_path": f"metadata-only://{CASE_004_UUID}/payload.exe",
        "extracted_metadata": {"storage_tier": "METADATA_ONLY", "upload_eligible": False},
    }
    txt, tmeta = EvidenceService.read_text_artifact(meta_ev)
    assert txt is None and tmeta["status"] == "METADATA_ONLY_NOT_UPLOADED"

    p, pmeta = EvidenceService.open_s3_binary_verified(meta_ev, case_id=CASE_004_UUID)
    assert p is None and pmeta["status"] == "METADATA_ONLY_NOT_UPLOADED"

    adapter = WindowsEvidenceAdapter(CASE_004_UUID, CASE_004_NUMBER, use_cache=False)
    parsed = adapter.parse_artifact_entry(meta_ev, allow_s3=True)
    assert parsed["status"] == "METADATA_ONLY_NOT_UPLOADED"
    assert parsed["records"] == []


def test_case004_full_isolated_ingestion_with_journal_and_rollback(tmp_path: Path) -> None:
    cm_path = BACKEND_ROOT / "data" / "case004" / "case004_cloud_manifest.json"
    rp_path = BACKEND_ROOT / "data" / "case004" / "case004_investigation_report.json"
    if not (cm_path.is_file() and rp_path.is_file()):
        pytest.skip("Local gitignored Case 004 manifest/report not present")

    cloud_manifest = json.loads(cm_path.read_text(encoding="utf-8"))
    report = json.loads(rp_path.read_text(encoding="utf-8"))
    if not report.get("entities") or not report.get("relationships"):
        pytest.skip("Report does not include full entities/relationships arrays")

    # 1. Verify approved manifest scope
    assert cloud_manifest["summary"]["proposed_upload_count"] == 181
    assert cloud_manifest["summary"]["proposed_upload_bytes"] == 11456849
    assert cloud_manifest["summary"]["metadata_only_count"] == 843
    assert cloud_manifest["summary"]["excluded_raw_segments_count"] == 8

    # 2. Verify dry-run reports non-zero entities, relationships, timeline events
    dry = asyncio.run(ingest_case004_to_db(cloud_manifest, "", report=report, dry_run=True))
    assert dry["planned_inserts"]["evidence_cloud_backed"] == 181
    assert dry["planned_inserts"]["evidence_metadata_only"] == 843
    assert dry["planned_inserts"]["evidence_total"] == 1024
    assert dry["planned_inserts"]["entities"] == len(report["entities"]) > 0
    assert dry["planned_inserts"]["relationships"] == len(report["relationships"]) > 0
    assert dry["planned_inserts"]["timeline_events"] > 0
    assert dry["planned_inserts"]["investigation_tasks_telemetry"] == len(report["agent_telemetry"])

    # 3. Mock S3 upload with journal tracking (only if local sources are actually readable in env)
    journal = _new_journal("testop001", dry_run=False)
    sample_local = cloud_manifest["upload_items"][0].get("local_source_path")
    sample_readable = False
    if sample_local and os.path.isfile(sample_local):
        try:
            with open(sample_local, "rb") as _f:
                _f.read(1)
            sample_readable = True
        except OSError:
            sample_readable = False
    if sample_readable:
        fake_s3 = _FakeS3()
        up1 = upload_cloud_manifest_to_s3(cloud_manifest, fake_s3, "mock-bucket", dry_run=False, journal=journal)
        assert up1["uploaded"] == 181 and up1["conflicts"] == 0 and up1["missing_local"] == 0
        assert len(journal["newly_created_s3_keys"]) == 181
        journal2 = _new_journal("testop002", dry_run=False)
        up2 = upload_cloud_manifest_to_s3(cloud_manifest, fake_s3, "mock-bucket", dry_run=False, journal=journal2)
        assert up2["uploaded"] == 0 and up2["skipped_verified"] == 181
        assert len(journal2["pre_existing_verified_s3_keys"]) == 181

    # 4. Transactional rollback test on isolated temp DB
    rb_db = tmp_path / "rb_case004.db"
    rb_url = f"sqlite+aiosqlite:///{rb_db.as_posix()}"
    with pytest.raises(RuntimeError, match="Simulated mid-ingestion"):
        asyncio.run(ingest_case004_to_db(cloud_manifest, rb_url, report=report, dry_run=False, create_tables_if_missing=True, simulate_failure=True))
    conn = sqlite3.connect(rb_db)
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0
    conn.close()

    # 5. Full transactional ingestion + idempotent re-run
    db_file = tmp_path / "full_case004.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    res1 = asyncio.run(ingest_case004_to_db(cloud_manifest, db_url, report=report, dry_run=False, create_tables_if_missing=True, journal=journal))
    assert res1["status"] == "INGESTED"
    assert res1["counts"]["evidence_cloud_backed"] == 181
    assert res1["counts"]["evidence_metadata_only"] == 843
    assert res1["counts"]["entities"] == 429
    assert res1["counts"]["relationships"] == 402
    assert res1["counts"]["findings_anomalies"] == 4
    assert res1["counts"]["findings_timeline_events"] > 0
    assert res1["counts"]["leads"] == 5
    assert res1["counts"]["investigation_runs"] == 1
    assert res1["counts"]["investigation_tasks_telemetry"] >= 7
    assert "DB_TRANSACTIONAL_INGEST" in journal["completed_operations"]

    # Repeated ingestion produces zero duplicates
    res2 = asyncio.run(ingest_case004_to_db(cloud_manifest, db_url, report=report, dry_run=False))
    assert res2["status"] == "ALREADY_EXISTS_SKIPPED"

    conn = sqlite3.connect(db_file)
    assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1024
    assert conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 429
    assert conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0] == 402
    obs_cnt = conn.execute("SELECT COUNT(*) FROM relationships WHERE json_extract(properties, '$.classification') = 'OBSERVED'").fetchone()[0]
    inf_cnt = conn.execute("SELECT COUNT(*) FROM relationships WHERE json_extract(properties, '$.classification') = 'INFERRED'").fetchone()[0]
    assert obs_cnt == 360 and inf_cnt == 42
    conn.close()


def test_isolated_case003_reproducible_fixtures_for_baseline_contracts(tmp_path: Path) -> None:
    """
    Reproduces the exact Case 003 DB/S3 contracts of the 6 legacy tests that failed solely
    because local argus_local.db has 0 rows — without modifying those existing tests.
    """
    # Build synthetic isolated source DB with Case 003 (36 evidence files)
    ev_dir = tmp_path / "c3_ev"
    ev_dir.mkdir()
    src_db = tmp_path / "c3_source.db"
    src_url = f"sqlite+aiosqlite:///{src_db.as_posix()}"

    async def _seed_and_verify() -> None:
        eng = create_async_engine(src_url, future=True)
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sf = async_sessionmaker(bind=eng, class_=AsyncSession, expire_on_commit=False)

        async with sf() as db:
            inv1 = User(id="c3-u1", username="c3_inv1", email="c3_u1@example.test", hashed_password=PasswordSecurity.hash_password("Pass1234!"), role=UserRole.INVESTIGATOR, is_active=True)
            inv2 = User(id="c3-u2", username="c3_inv2", email="c3_u2@example.test", hashed_password=PasswordSecurity.hash_password("Pass1234!"), role=UserRole.INVESTIGATOR, is_active=True)
            db.add_all([inv1, inv2])
            await db.flush()
            db.add(Case(id=CASE_003_UUID, case_number=CASE_003_NUMBER, case_profile=CASE_PROFILE_LINUX_003, title="Ubuntu 003 Fixture", status=CaseStatus.ACTIVE, assigned_investigator_id=inv1.id, created_by_id=inv1.id))
            await db.flush()

            for i in range(36):
                fname = "auth.log" if i == 0 else (f"artifact_{i:02d}.log")
                content = b"Sep 11 10:00:00 ubuntu sshd[1]: Accepted publickey for student\n" if i == 0 else f"line {i}\n".encode()
                fid = str(uuid.uuid5(uuid.UUID(CASE_003_UUID), f"EV:{i}"))
                fp = ev_dir / f"{fid}_{fname}"
                fp.write_bytes(content)
                db.add(Evidence(
                    id=fid, case_id=CASE_003_UUID, file_name=fname, file_path=str(fp),
                    file_type="LOG", mime_type="text/plain",
                    hash_sha256=hashlib.sha256(content).hexdigest(), file_size_bytes=str(len(content)),
                    extracted_metadata={},
                ))
            await db.commit()

            # Verify Case 003 export -> idempotent mock S3 upload -> transactional import
            bundle = export_case_bundle(source_db_path=str(src_db), case_id=CASE_003_UUID)
            assert len(bundle["evidence_manifest"]) == 36
            fake_s3 = _FakeS3()
            # Wrap put_object/get_object/head_object adapter compatible with migrate_case003_to_postgres
            up1 = upload_manifest_to_s3(bundle["evidence_manifest"], fake_s3, "mock-bucket")
            assert len(up1) == 36 and all(r["status"] == "UPLOADED_AND_VERIFIED" for r in up1)
            up2 = upload_manifest_to_s3(bundle["evidence_manifest"], fake_s3, "mock-bucket")
            assert len(up2) == 36 and all(r["status"] == "SKIPPED_VERIFIED" for r in up2)

            tgt_url = f"sqlite+aiosqlite:///{(tmp_path / 'c3_target.db').as_posix()}"
            imp1 = await import_case_bundle(bundle, tgt_url, use_object_keys=True)
            assert imp1["status"] == "MIGRATED" and imp1["counts"]["evidence"] == 36
            imp2 = await import_case_bundle(bundle, tgt_url, use_object_keys=True)
            assert imp2["status"] == "ALREADY_EXISTS_SKIPPED"

            # Verify Case 003 API contracts: shared read access + repeated activation idempotence
            from app.api.cases import activate_benchmark_case_003, get_case_evidence_paginated
            act1 = await activate_benchmark_case_003(current_user=inv1, db=db)
            act2 = await activate_benchmark_case_003(current_user=inv2, db=db)
            assert act1.id == act2.id == CASE_003_UUID
            ev_p1 = await get_case_evidence_paginated(CASE_003_UUID, current_user=inv1, db=db)
            ev_p2 = await get_case_evidence_paginated(CASE_003_UUID, current_user=inv2, db=db)
            assert ev_p1["total"] == 36 and ev_p2["total"] == 36

            # JWT expired token rejection sanity
            expired = jwt.encode(
                {"sub": inv1.id, "role": inv1.role.value, "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp())},
                settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM,
            )
            with pytest.raises(Exception):
                JWTService.decode_token(expired)

        await eng.dispose()

    asyncio.run(_seed_and_verify())


def test_preflight_env_check_never_leaks_secret_values(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = "SUPER_SECRET_SENTINEL_DO_NOT_LEAK_999"
    monkeypatch.setenv("S3_SECRET_ACCESS_KEY", sentinel)
    res = check_env_presence()
    serialized = json.dumps(res)
    assert sentinel not in serialized
    assert res["env_var_presence"]["S3_SECRET_ACCESS_KEY"] is True
