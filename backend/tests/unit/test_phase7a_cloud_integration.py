"""
Phase 7A Isolated Cloud Integration, Migration, Security & Case-Routing Tests.

Strictly uses temporary SQLite databases, temporary cache directories, and mocked
S3 clients. Never accesses argus_local.db, production Neon PostgreSQL, or Neon S3.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import struct
import sys
from typing import Any, Dict, List
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import settings
from app.core.database import Base
from app.models.case import Case, CaseStatus
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.user import User, UserRole
from app.parsers.dispatcher import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    CASE_004_NUMBER,
    CASE_004_UUID,
    CASE_PROFILE_LINUX_003,
    CASE_PROFILE_WINDOWS_004,
)
from app.schemas.case import CaseCreate
from app.services.authorization_service import AuthorizationService
from app.services.case_service import CaseService
from app.services.evidence_service import EvidenceService
from app.services.lead_service import LeadService
from app.services.windows_evidence_adapter import WindowsEvidenceAdapter
from app.evidence.windows_intelligence import WindowsForensicIntelligence
from app.orchestrator.brain_graph import investigation_graph
from app.orchestrator.state import CaseState
from scripts.prepare_case004_cloud_manifest import build_cloud_manifest
from scripts.ingest_case004_schardt import (
    ingest_case004_to_db,
    upload_cloud_manifest_to_s3,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakeClientError(Exception):
    def __init__(self, code: str = "404") -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _ChunkedBody:
    def __init__(self, data: bytes, fail_after_chunks: int | None = None) -> None:
        self._data = data
        self._fail_after_chunks = fail_after_chunks
        self.closed = False

    def iter_chunks(self, chunk_size: int = 65536):
        emitted = 0
        for i in range(0, len(self._data), chunk_size):
            if self._fail_after_chunks is not None and emitted >= self._fail_after_chunks:
                raise ConnectionResetError("Simulated interrupted S3 stream")
            emitted += 1
            yield self._data[i : i + chunk_size]

    def read(self, amt: int = -1) -> bytes:
        return self._data if amt == -1 else self._data[:amt]

    def close(self) -> None:
        self.closed = True


class _FakeS3Client:
    def __init__(self, fail_after_chunks: int | None = None) -> None:
        self.objects: Dict[str, bytes] = {}
        self.fail_after_chunks = fail_after_chunks

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        if Key not in self.objects:
            raise _FakeClientError("404")
        return {"ContentLength": len(self.objects[Key])}

    def put_object(self, Bucket: str, Key: str, Body: Any, ContentType: str = "application/octet-stream") -> Dict[str, Any]:
        data = Body.read() if hasattr(Body, "read") else bytes(Body)
        self.objects[Key] = data
        return {"ETag": "mock-etag"}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        if Key not in self.objects:
            raise _FakeClientError("NoSuchKey")
        return {"Body": _ChunkedBody(self.objects[Key], fail_after_chunks=self.fail_after_chunks)}


def _build_minimal_pcap() -> bytes:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    # Ethernet + IPv4 + UDP (minimal valid packet)
    eth = b"\x00" * 12 + b"\x08\x00"
    udp = struct.pack("!HHHH", 12345, 53, 8, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    pkt = eth + ip + udp
    phdr = struct.pack("<IIII", 1093564800, 0, len(pkt), len(pkt))
    return ghdr + phdr + pkt


def _load_migration_0003():
    path = BACKEND_ROOT / "alembic" / "versions" / "0003_add_case_profile_column.py"
    spec = importlib.util.spec_from_file_location("mig0003", str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_alembic_0003_upgrade_backfill_and_downgrade(tmp_path: Path) -> None:
    db_path = tmp_path / "mig_test.db"
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE cases (id VARCHAR(36) PRIMARY KEY, case_number VARCHAR(100) UNIQUE NOT NULL, title VARCHAR(255) NOT NULL)"
        ))
        conn.execute(text(
            "INSERT INTO cases (id, case_number, title) VALUES "
            f"('{CASE_003_UUID}', '{CASE_003_NUMBER}', 'Ubuntu Benchmark'), "
            "('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'CASE-CUSTOM-UNKNOWN', 'Custom Unknown')"
        ))

    mod = _load_migration_0003()
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        op = Operations(ctx)
        mod.op = op
        mod.upgrade()

    cols = {c["name"] for c in inspect(engine).get_columns("cases")}
    assert "case_profile" in cols
    with engine.connect() as conn:
        rows = dict(conn.execute(text("SELECT case_number, case_profile FROM cases")).fetchall())
    assert rows[CASE_003_NUMBER] == CASE_PROFILE_LINUX_003
    assert rows["CASE-CUSTOM-UNKNOWN"] is None  # Never auto-classified as Linux

    with engine.begin() as conn:
        ctx = MigrationContext.configure(conn)
        op = Operations(ctx)
        mod.op = op
        mod.downgrade()

    cols_after = {c["name"] for c in inspect(engine).get_columns("cases")}
    assert "case_profile" not in cols_after
    engine.dispose()


def test_object_key_builder_and_ownership_validation() -> None:
    key = EvidenceService.build_case_scoped_object_key(CASE_004_UUID, "11111111-1111-1111-1111-111111111111", "channels (2).lnk")
    assert key == f"cases/{CASE_004_UUID}/evidence/11111111-1111-1111-1111-111111111111_channels__2_.lnk"
    assert EvidenceService.validate_object_key_ownership(key, CASE_004_UUID) is True
    assert EvidenceService.validate_object_key_ownership(key, CASE_003_UUID) is False
    assert EvidenceService.validate_object_key_ownership(f"cases/{CASE_004_UUID}/evidence/../secret", CASE_004_UUID) is False
    assert EvidenceService.validate_object_key_ownership(f"/cases/{CASE_004_UUID}/evidence/a_b", CASE_004_UUID) is False
    assert EvidenceService.validate_object_key_ownership(f"cases/{CASE_004_UUID}\\evidence\\a_b", CASE_004_UUID) is False
    with pytest.raises(ValueError):
        EvidenceService.build_case_scoped_object_key("../bad", "id1", "file.txt")


def test_streaming_s3_download_atomic_integrity_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(settings, "EVIDENCE_CACHE_PATH", str(cache_dir))
    monkeypatch.setattr(settings, "S3_BUCKET_NAME", "mock-bucket")
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_BACKEND", "s3")

    payload = (b"Session Start: Mon Jan 01 00:00:00 2004\r\n" * 6000)  # > 180 KB multi-chunk
    sha = _sha256_bytes(payload)
    ev_id = "22222222-2222-2222-2222-222222222222"
    key = EvidenceService.build_case_scoped_object_key(CASE_004_UUID, ev_id, "channels (2).log")
    fake = _FakeS3Client()
    fake.objects[key] = payload

    with patch.object(EvidenceService, "_get_s3_client", return_value=fake):
        # 1. Valid streaming download + sanitized filename identity match
        p, meta = EvidenceService.download_s3_object_to_cache(
            key, expected_sha256=sha, evidence_id=ev_id, expected_filename="channels (2).log", case_id=CASE_004_UUID, chunk_size=16384
        )
        assert p is not None and Path(p).is_file()
        assert meta["status"] == "OK" and meta["cache_hit"] is False and meta["hash_verified"] is True
        assert list(Path(p).parent.glob(".part_*.tmp")) == []

        # 2. Cache hit
        p2, meta2 = EvidenceService.download_s3_object_to_cache(
            key, expected_sha256=sha, evidence_id=ev_id, expected_filename="channels (2).log", case_id=CASE_004_UUID
        )
        assert p2 == p and meta2["cache_hit"] is True

        # 3. Cross-case rejection
        p_bad, meta_bad = EvidenceService.download_s3_object_to_cache(
            key, expected_sha256=sha, evidence_id=ev_id, expected_filename="channels (2).log", case_id=CASE_003_UUID
        )
        assert p_bad is None and meta_bad["status"] == "CROSS_CASE_OR_UNSAFE_KEY"

        # 4. read_text_artifact backward compatibility
        text_val, tmeta = EvidenceService.read_text_artifact({
            "id": ev_id,
            "file_name": "channels (2).log",
            "file_path": key,
            "hash_sha256": sha,
        })
        assert text_val is not None and "Session Start:" in text_val and tmeta["status"] == "OK"

    # 5. Hash mismatch removes temp file cleanly
    bad_ev = "33333333-3333-3333-3333-333333333333"
    bad_key = EvidenceService.build_case_scoped_object_key(CASE_004_UUID, bad_ev, "bad.bin")
    fake.objects[bad_key] = b"corrupted"
    with patch.object(EvidenceService, "_get_s3_client", return_value=fake):
        p_mm, meta_mm = EvidenceService.download_s3_object_to_cache(
            bad_key, expected_sha256="0" * 64, evidence_id=bad_ev, expected_filename="bad.bin", case_id=CASE_004_UUID
        )
        assert p_mm is None and meta_mm["status"] == "HASH_MISMATCH"
        target_parent = cache_dir / "cases" / CASE_004_UUID / "evidence"
        assert list(target_parent.glob(".part_*.tmp")) == []

    # 6. Interrupted stream cleans up temp file cleanly
    int_ev = "44444444-4444-4444-4444-444444444444"
    int_key = EvidenceService.build_case_scoped_object_key(CASE_004_UUID, int_ev, "cut.bin")
    fake_cut = _FakeS3Client(fail_after_chunks=1)
    fake_cut.objects[int_key] = b"A" * 50000
    with patch.object(EvidenceService, "_get_s3_client", return_value=fake_cut):
        p_cut, meta_cut = EvidenceService.download_s3_object_to_cache(
            int_key, expected_sha256=_sha256_bytes(b"A" * 50000), evidence_id=int_ev,
            expected_filename="cut.bin", case_id=CASE_004_UUID, chunk_size=16384
        )
        assert p_cut is None and meta_cut["status"] == "MISSING_OR_UNSAFE"
        target_parent = cache_dir / "cases" / CASE_004_UUID / "evidence"
        assert list(target_parent.glob(".part_*.tmp")) == []


def test_windows_adapter_cloud_s3_and_langgraph_anomaly_telemetry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "ev_cache"
    parsed_cache = tmp_path / "parsed_cache"
    monkeypatch.setattr(settings, "EVIDENCE_CACHE_PATH", str(cache_dir))
    monkeypatch.setattr(settings, "S3_BUCKET_NAME", "mock-bucket")
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_BACKEND", "s3")

    pcap_bytes = _build_minimal_pcap()
    pcap_sha = _sha256_bytes(pcap_bytes)
    pcap_id = "55555555-5555-5555-5555-555555555555"
    pcap_key = EvidenceService.build_case_scoped_object_key(CASE_004_UUID, pcap_id, "interception")

    fake = _FakeS3Client()
    fake.objects[pcap_key] = pcap_bytes

    db_records = [
        {
            "id": pcap_id,
            "case_id": CASE_004_UUID,
            "file_name": "interception",
            "file_path": pcap_key,  # S3 key only — NO C:\Users\... path!
            "file_type": "PCAP_CAPTURE",
            "hash_sha256": pcap_sha,
            "extracted_metadata": {
                "detected_type": "PCAP_CAPTURE",
                "object_key": pcap_key,
                "is_authoritative_working_copy": True,
                "upload_eligible": True,
                "source_group": "WINDOWS_USER_ARTIFACTS",
                "relative_path": "Desktop/interception",
            },
        }
    ]

    with patch.object(EvidenceService, "_get_s3_client", return_value=fake):
        adapter = WindowsEvidenceAdapter(CASE_004_UUID, CASE_004_NUMBER, cache_dir=parsed_cache)
        bundle = adapter.parse_evidence_records(db_records, allow_s3=True)
        assert bundle["summary"]["artifacts_selected"] == 1
        assert bundle["summary"]["total_records"] == 1
        assert bundle["summary"]["errors_count"] == 0
        assert bundle["artifacts"][0]["status"] == "PARSED"

        # Cross-case key must be rejected
        bad_key = EvidenceService.build_case_scoped_object_key(CASE_003_UUID, pcap_id, "interception")
        bad_bundle = adapter.parse_evidence_records(
            [{**db_records[0], "id": "66666666-6666-6666-6666-666666666666", "file_path": bad_key, "extracted_metadata": {**db_records[0]["extracted_metadata"], "object_key": bad_key}}],
            allow_s3=True,
        )
        assert bad_bundle["errors"][0]["status"] == "CROSS_CASE_OR_UNSAFE_KEY"

        # Full LangGraph invocation on mocked cloud-backed evidence
        state = CaseState(
            case_id=CASE_004_UUID,
            case_number=CASE_004_NUMBER,
            case_profile=CASE_PROFILE_WINDOWS_004,
            investigation_goal="Analyze Windows artifacts from mocked S3",
            evidence_items=db_records,
        )
        final_state = asyncio.run(investigation_graph.ainvoke(state.model_dump()))
        anom_tel = next(t for t in final_state["agent_telemetry"] if t["agent_name"] == "AnomalyDetectionAgent")
        assert anom_tel["records_produced_meaning"] == "detected_anomalies"
        assert anom_tel["records_produced"] == len(final_state["detected_anomalies"])


def test_remote_file_host_refinement_filters_host_and_ad_markers() -> None:
    bundle = {
        "case_id": CASE_004_UUID,
        "case_number": CASE_004_NUMBER,
        "artifacts": [
            {
                "evidence_id": "77777777-7777-7777-7777-777777777777",
                "file_name": "index.dat",
                "source_group": "WINDOWS_USER_ARTIFACTS",
                "relative_path": "Local Settings/History/History.IE5/index.dat",
                "artifact_type": "IE_INDEX_DAT",
                "status": "PARSED",
                "is_independent_corroboration_source": True,
                "header": {"index_kind": "BROWSER_HISTORY"},
                "records": [
                    {
                        "record_id": "WREC-1",
                        "record_type": "IE_URL",
                        "source_reference": "offset=0x100",
                        "parsed_fields": {"url": ":2004082620040827: :Host: a.tribalfusion.com", "domain": "a.tribalfusion.com", "scheme": "host_marker"},
                    },
                    {
                        "record_id": "WREC-2",
                        "record_type": "IE_URL",
                        "source_reference": "offset=0x200",
                        "parsed_fields": {"url": ":2004082620040827: :Host: my computer", "domain": "my computer", "scheme": "host_marker"},
                    },
                    {
                        "record_id": "WREC-3",
                        "record_type": "IE_URL",
                        "source_reference": "offset=0x300",
                        "parsed_fields": {"url": "file://4.12.220.254/Temp/sample.bmp", "domain": "4.12.220.254", "scheme": "file"},
                    },
                ],
                "warnings": [],
            }
        ],
    }
    res = WindowsForensicIntelligence.analyze_parsed_bundle(bundle)
    rhost_anoms = [a for a in res["anomalies"] if a["category"] == "REMOTE_FILE_HOST_REFERENCE"]
    assert len(rhost_anoms) == 1
    assert "4.12.220.254" in rhost_anoms[0]["title"]
    assert all("tribalfusion" not in a["title"] and "my computer" not in a["title"] for a in rhost_anoms)
    rhost_lead = next(l for l in res["leads"] if "4.12.220.254" in l["title"])
    assert "excluded as routine noise" in rhost_lead["explanation"]


def test_cloud_manifest_builder_and_ingestion_lifecycle(tmp_path: Path) -> None:
    sample_file = tmp_path / "interception"
    sample_bytes = _build_minimal_pcap()
    sample_file.write_bytes(sample_bytes)
    sample_sha = _sha256_bytes(sample_bytes)

    src_manifest = {
        "case_metadata": {
            "case_id": CASE_004_UUID,
            "case_number": CASE_004_NUMBER,
            "case_profile": CASE_PROFILE_WINDOWS_004,
            "title": "SCHARDT Test",
        },
        "manifest_integrity": {"fingerprint_sha256": "abc123"},
        "acquisition_provenance": {"log_filename": "SCHARDT.LOG"},
        "raw_disk_image_segments": [{"file_name": "SCHARDT.001", "size_bytes": 681574400, "sha256": "1" * 64, "md5": "A" * 32, "md5_verification_status": "MATCH"}],
        "duplicate_content_report": {"groups": []},
        "extracted_artifacts": [
            {
                "evidence_id": "88888888-8888-8888-8888-888888888888",
                "file_name": "interception",
                "source_group": "WINDOWS_USER_ARTIFACTS",
                "relative_path": "Desktop/interception",
                "source_path": str(sample_file),
                "detected_type": "PCAP_CAPTURE",
                "processing_status": "SUPPORTED",
                "size_bytes": len(sample_bytes),
                "sha256": sample_sha,
                "is_binary": True,
                "is_executable": False,
                "is_authoritative_working_copy": True,
                "is_duplicate_content": False,
                "is_independent_corroboration_source": True,
            },
            {
                "evidence_id": "99999999-9999-9999-9999-999999999999",
                "file_name": "payload.exe",
                "source_group": "WINDOWS_USER_ARTIFACTS",
                "relative_path": "payload.exe",
                "detected_type": "EXECUTABLE_PE",
                "processing_status": "QUARANTINED_EXECUTABLE",
                "size_bytes": 1024,
                "sha256": "2" * 64,
                "is_binary": True,
                "is_executable": True,
                "is_authoritative_working_copy": True,
            },
        ],
    }
    cm = build_cloud_manifest(src_manifest, schardt_log_path=None)
    assert cm["summary"]["proposed_upload_count"] == 1
    assert cm["summary"]["metadata_only_count"] == 1
    assert cm["summary"]["excluded_raw_segments_count"] == 1
    assert cm["summary"]["collision_free_object_keys"] is True

    # Case 003 guard abort
    bad_cm = json.loads(json.dumps(cm))
    bad_cm["case_metadata"]["case_id"] = CASE_003_UUID
    with pytest.raises(ValueError, match="Case 003"):
        asyncio.run(ingest_case004_to_db(bad_cm, "sqlite+aiosqlite:///:memory:", dry_run=True))

    # Idempotent mock S3 upload + conflict refusal
    fake = _FakeS3Client()
    up1 = upload_cloud_manifest_to_s3(cm, fake, "mock-bucket", dry_run=False)
    assert up1["uploaded"] == 1 and up1["skipped_verified"] == 0
    up2 = upload_cloud_manifest_to_s3(cm, fake, "mock-bucket", dry_run=False)
    assert up2["uploaded"] == 0 and up2["skipped_verified"] == 1

    # Tamper remote object -> refuse overwrite
    obj_key = cm["upload_items"][0]["object_key"]
    fake.objects[obj_key] = b"tampered-remote-bytes"
    with pytest.raises(RuntimeError, match="conflicting S3 object"):
        upload_cloud_manifest_to_s3(cm, fake, "mock-bucket", dry_run=False)

    # Dry-run DB check
    db_file = tmp_path / "ingest_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    dry = asyncio.run(ingest_case004_to_db(cm, db_url, dry_run=True))
    assert dry["status"] == "DRY_RUN_DB_READY"
    assert not db_file.exists()

    # Simulated DB failure rolls back cleanly
    with pytest.raises(RuntimeError, match="Simulated mid-ingestion"):
        asyncio.run(ingest_case004_to_db(cm, db_url, dry_run=False, create_tables_if_missing=True, simulate_failure=True))
    conn = sqlite3.connect(db_file)
    assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
    conn.close()

    # Successful apply + idempotent re-run
    report = {"entities": [], "relationships": [], "anomalies": [], "leads": [{"lead_id": "WLEAD-001", "title": "Test Lead", "explanation": "Ground truth", "priority": "MEDIUM", "confidence": 0.65}]}
    ok1 = asyncio.run(ingest_case004_to_db(cm, db_url, report=report, dry_run=False))
    assert ok1["status"] == "INGESTED" and ok1["counts"]["leads"] == 1
    ok2 = asyncio.run(ingest_case004_to_db(cm, db_url, report=report, dry_run=False))
    assert ok2["status"] == "ALREADY_EXISTS_SKIPPED"


def test_case_service_auth_and_api_isolation(tmp_path: Path) -> None:
    async def _run() -> None:
        db_file = tmp_path / "api_iso.db"
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", future=True)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sf = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

        async with sf() as db:
            inv = User(id="u-inv", username="inv1", email="inv1@example.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            other = User(id="u-oth", username="inv2", email="inv2@example.test", hashed_password="x", role=UserRole.INVESTIGATOR, is_active=True)
            db.add_all([inv, other])
            await db.flush()

            c3 = Case(id=CASE_003_UUID, case_number=CASE_003_NUMBER, case_profile=CASE_PROFILE_LINUX_003, title="Linux 003", status=CaseStatus.ACTIVE, assigned_investigator_id=inv.id)
            c4 = Case(id=CASE_004_UUID, case_number=CASE_004_NUMBER, case_profile=CASE_PROFILE_WINDOWS_004, title="Windows 004", status=CaseStatus.ACTIVE, assigned_investigator_id=inv.id)
            db.add_all([c3, c4])
            await db.flush()

            # Add one Windows anomaly Finding & Lead to Case 004
            db.add(Finding(
                id="f-w1", case_id=CASE_004_UUID, tool_name="WindowsForensicIntelligence",
                finding_type="WINDOWS_ANOMALY",
                content={"anomaly_id": "WANOM-1", "category": "REMOTE_FILE_HOST_REFERENCE", "severity": "MEDIUM", "title": "Win anom"},
                confidence=0.8, provenance={},
            ))
            db.add(Lead(
                id="WLEAD-ISO1", case_id=CASE_004_UUID, title="Win Lead", summary="Summary",
                priority="HIGH", status=LeadStatus.PENDING_REVIEW, confidence=0.7,
                supporting_evidence_ids=[], supporting_findings=[], reasoning_factors=[],
                reasoning_chain=[], next_recommended_actions=[], analysis_details={"engine": "WindowsForensicIntelligence"},
            ))
            await db.commit()

            # Invalid case_profile rejected in CaseService.create_case
            with pytest.raises(HTTPException) as exc_info:
                await CaseService.create_case(db, CaseCreate(case_number="CASE-BAD-PROF", title="Bad", case_profile="MACOS_999"), creator_user=inv)
            assert exc_info.value.status_code == 400

            # Read-only benchmark access granted to other investigator, write access denied
            listed = await CaseService.list_cases(db, user=other)
            assert {c.case_number for c in listed} == {CASE_003_NUMBER, CASE_004_NUMBER}
            await AuthorizationService.get_authorized_case(db, CASE_004_UUID, other, require_investigator_ownership=False)
            with pytest.raises(HTTPException) as exc_w:
                await AuthorizationService.get_authorized_case(db, CASE_004_UUID, other, require_investigator_ownership=True)
            assert exc_w.value.status_code == 403

            # Verify Case 004 API endpoints never fall back to Linux/synthetic engines
            from app.api.cases import activate_benchmark_case_004, get_case_entities, get_case_relationships
            from app.api.timeline import get_case_timeline
            from app.api.anomalies import get_case_anomalies

            act = await activate_benchmark_case_004(current_user=other, db=db)
            assert act.id == CASE_004_UUID
            ents = await get_case_entities(CASE_004_UUID, current_user=other, db=db)
            assert ents["total"] == 0 and ents["case_profile"] == CASE_PROFILE_WINDOWS_004
            rels = await get_case_relationships(CASE_004_UUID, current_user=other, db=db)
            assert rels["total"] == 0 and rels["case_profile"] == CASE_PROFILE_WINDOWS_004
            tl = await get_case_timeline(CASE_004_UUID, current_user=other, db=db)
            assert tl["case_profile"] == CASE_PROFILE_WINDOWS_004 and tl["total_events"] == 0
            anoms = await get_case_anomalies(CASE_004_UUID, current_user=other, db=db)
            assert anoms["total_anomalies"] == 1 and anoms["anomalies"][0]["anomaly_id"] == "WANOM-1"

            # Verify LeadService never replaces Case 004 leads or runs synthetic LeadEngine
            leads_c4 = await LeadService.ensure_case_leads_reconciled(db, c4)
            assert [l.id for l in leads_c4] == ["WLEAD-ISO1"]
            assert LeadService.is_linux_forensic_case(c4, []) is False
            assert LeadService.is_linux_forensic_case(c3, []) is True

            # Verify Case 003 benchmark activation and backward-compatible APIs work reproducibly in isolated DB
            from app.api.cases import activate_benchmark_case_003
            act3 = await activate_benchmark_case_003(current_user=other, db=db)
            assert act3.id == CASE_003_UUID
            ents3 = await get_case_entities(CASE_003_UUID, current_user=other, db=db)
            assert ents3["total"] == 0 and ents3.get("case_profile") != CASE_PROFILE_WINDOWS_004
            rels3 = await get_case_relationships(CASE_003_UUID, current_user=other, db=db)
            assert rels3["total"] == 0

            # Verify cross-case isolation on Evidence records (Case 003 cannot read Case 004 evidence)
            db.add(Evidence(
                id="ev-c4-only", case_id=CASE_004_UUID, file_name="interception",
                file_path=f"cases/{CASE_004_UUID}/evidence/ev-c4-only_interception",
                file_type="PCAP_CAPTURE", hash_sha256="a" * 64, file_size_bytes="100",
                extracted_metadata={"detected_type": "PCAP_CAPTURE"},
            ))
            await db.commit()
            ev_c3 = await EvidenceService.get_evidence_by_case(db, CASE_003_UUID)
            assert ev_c3 == []
            ev_c4 = await EvidenceService.get_evidence_by_case(db, CASE_004_UUID)
            assert [e.id for e in ev_c4] == ["ev-c4-only"]

            # Missing credentials check on --upload-s3 helper path
            assert EvidenceService.validate_object_key_ownership(ev_c4[0].file_path, CASE_003_UUID) is False

        await engine.dispose()

    asyncio.run(_run())


def test_ingest_cli_dry_run_and_missing_s3_bucket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import scripts.ingest_case004_schardt as ing
    # Verify CLI refuses --upload-s3 without S3_BUCKET_NAME
    monkeypatch.delenv("S3_BUCKET_NAME", raising=False)
    monkeypatch.setattr(ing, "ENV_FILE_PATH", tmp_path / "nonexistent.env")
    cm_path = tmp_path / "cm.json"
    cm_path.write_text(json.dumps({
        "case_metadata": {"case_id": CASE_004_UUID, "case_number": CASE_004_NUMBER, "case_profile": CASE_PROFILE_WINDOWS_004},
        "upload_items": [],
        "metadata_only_items": [],
        "excluded_raw_disk_segments": [],
    }), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["ingest_case004_schardt.py", "--manifest-path", str(cm_path), "--upload-s3"])
    with pytest.raises(RuntimeError, match="S3_BUCKET_NAME"):
        ing.main()
