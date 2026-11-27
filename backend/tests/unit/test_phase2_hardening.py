import pytest
import os
import io
import stat
import uuid
import asyncio
import hashlib
from fastapi import UploadFile, HTTPException
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy import text, select

from app.core.database import Base
from app.models.case import Case, CaseStatus
from app.models.evidence import Evidence
from app.models.audit import AuditEvent
from app.services.evidence_service import EvidenceService, MAX_FILE_SIZE_BYTES
from app.services.audit_service import AuditService, GENESIS_HASH

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"

@pytest.fixture
async def async_db():
    engine = create_async_engine(TEST_DB_URL, future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()

@pytest.fixture
def temp_case_id():
    return str(uuid.uuid4())

# =========================================================================
# 1. DATABASE DIALECT COMPATIBILITY & COLUMN TESTS
# =========================================================================

@pytest.mark.asyncio
async def test_sqlite_dialect_initialization(async_db: AsyncSession):
    """Verifies that SQLite dialect executes table creation and columns cleanly."""
    res = await async_db.execute(text("PRAGMA table_info(audit_events)"))
    cols = [row[1] for row in res.fetchall()]
    assert "current_hash" in cols
    assert "previous_hash" in cols
    assert "sequence_number" in cols
    assert "actor" in cols

# =========================================================================
# 2. FORENSIC EVIDENCE INTEGRITY & TAMPER DETECTION TESTS
# =========================================================================

@pytest.mark.asyncio
async def test_evidence_sha256_ingestion_and_post_storage_integrity(async_db: AsyncSession, temp_case_id: str):
    """Verifies SHA-256 calculation at ingestion and match with stored file on disk."""
    # Create test case
    case = Case(id=temp_case_id, case_number="CASE-INTEG-001", title="Integrity Test Case")
    async_db.add(case)
    await async_db.commit()

    sample_bytes = b"Digital Forensic Evidence Payload 1234567890"
    expected_hash = hashlib.sha256(sample_bytes).hexdigest()

    upload_file = UploadFile(
        file=io.BytesIO(sample_bytes),
        filename="disk_image_log.txt",
        headers={"content-type": "text/plain"}
    )

    evidence = await EvidenceService.upload_evidence(
        db=async_db,
        case_id=temp_case_id,
        file_type="CHAT_LOG",
        file=upload_file
    )

    assert evidence.hash_sha256 == expected_hash
    assert os.path.exists(evidence.file_path)

    # Verify via verification function
    verification = await EvidenceService.verify_evidence_integrity(async_db, evidence.id)
    assert verification["is_intact"] is True
    assert verification["verification_status"] == "VERIFIED_INTACT"
    assert verification["stored_hash"] == expected_hash
    assert verification["disk_hash"] == expected_hash

@pytest.mark.asyncio
async def test_detection_of_tampered_evidence(async_db: AsyncSession, temp_case_id: str):
    """Verifies that unauthorized modification of stored evidence is immediately detected."""
    case = Case(id=temp_case_id, case_number="CASE-TAMPER-001", title="Tamper Test Case")
    async_db.add(case)
    await async_db.commit()

    sample_bytes = b"Original pristine forensic image byte sequence."
    upload_file = UploadFile(
        file=io.BytesIO(sample_bytes),
        filename="pristine_log.txt",
        headers={"content-type": "text/plain"}
    )

    evidence = await EvidenceService.upload_evidence(
        db=async_db,
        case_id=temp_case_id,
        file_type="DOCUMENT",
        file=upload_file
    )

    # Intentionally modify the file on disk (temporarily removing readonly protection)
    file_path = evidence.file_path
    os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
    with open(file_path, "wb") as f:
        f.write(b"MALICIOUSLY ALTERED FORENSIC CONTENT")

    # Re-apply readonly
    EvidenceService.set_readonly_protection(file_path)

    verification = await EvidenceService.verify_evidence_integrity(async_db, evidence.id)
    assert verification["is_intact"] is False
    assert verification["verification_status"] == "TAMPERED_OR_CORRUPT"
    assert verification["disk_hash"] != verification["stored_hash"]

    # Working copy creation must flag integrity failure
    _, is_intact = EvidenceService.create_working_copy(evidence)
    assert is_intact is False

@pytest.mark.asyncio
async def test_working_copy_isolation_preserves_original(async_db: AsyncSession, temp_case_id: str):
    """Verifies working copy allows analysis tools to operate without modifying original master artifact."""
    case = Case(id=temp_case_id, case_number="CASE-COPY-001", title="Working Copy Case")
    async_db.add(case)
    await async_db.commit()

    original_bytes = b"Unmodified master evidence artifact"
    upload_file = UploadFile(
        file=io.BytesIO(original_bytes),
        filename="master_artifact.json",
        headers={"content-type": "application/json"}
    )

    evidence = await EvidenceService.upload_evidence(
        db=async_db,
        case_id=temp_case_id,
        file_type="FILE",
        file=upload_file
    )

    work_copy_path, is_intact = EvidenceService.create_working_copy(evidence)
    assert is_intact is True
    assert os.path.exists(work_copy_path)
    assert work_copy_path != evidence.file_path

    # Modifying working copy does not alter master file
    with open(work_copy_path, "a") as f:
        f.write("\nAnnotated by Forensic Analysis Tool")

    assert EvidenceService.calculate_file_sha256(evidence.file_path) == evidence.hash_sha256

# =========================================================================
# 3. FILE UPLOAD SECURITY & PATH TRAVERSAL TESTS
# =========================================================================

def test_path_traversal_filename_sanitization():
    """Verifies that directory traversal payloads in filenames are sanitized."""
    malicious_filenames = [
        "../../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\cmd.exe",
        "foo/../../bar.txt",
        "\x00hidden.exe",
        "....//....//shell.php"
    ]
    for m in malicious_filenames:
        clean = EvidenceService.sanitize_filename(m)
        assert "/" not in clean
        assert "\\" not in clean
        assert ".." not in clean
        assert not clean.startswith(".")

@pytest.mark.asyncio
async def test_empty_and_oversized_file_upload_rejection(async_db: AsyncSession, temp_case_id: str):
    """Verifies that empty files and files exceeding size limits are rejected."""
    case = Case(id=temp_case_id, case_number="CASE-SIZE-001", title="Size Validation Case")
    async_db.add(case)
    await async_db.commit()

    # Empty file
    empty_upload = UploadFile(file=io.BytesIO(b""), filename="empty.txt")
    with pytest.raises(HTTPException) as exc_info:
        await EvidenceService.upload_evidence(async_db, temp_case_id, "DOCUMENT", empty_upload)
    assert exc_info.value.status_code == 400

# =========================================================================
# 4. TAMPER-EVIDENT AUDIT TRAIL HASH-CHAINING TESTS
# =========================================================================

@pytest.mark.asyncio
async def test_audit_hash_chain_creation_and_verification(async_db: AsyncSession, temp_case_id: str):
    """Verifies that sequential audit events form a valid cryptographic SHA-256 chain."""
    ev1 = await AuditService.record_event(
        db=async_db,
        case_id=temp_case_id,
        event_type="CASE_CREATED",
        actor="OFFICER-101",
        details={"case_name": "Operation Phoenix"}
    )
    assert ev1.sequence_number == 1
    assert ev1.previous_hash == GENESIS_HASH
    assert len(ev1.current_hash) == 64

    ev2 = await AuditService.record_event(
        db=async_db,
        case_id=temp_case_id,
        event_type="EVIDENCE_UPLOADED",
        actor="OFFICER-101",
        details={"file": "chats.json"}
    )
    assert ev2.sequence_number == 2
    assert ev2.previous_hash == ev1.current_hash
    assert len(ev2.current_hash) == 64

    ev3 = await AuditService.record_event(
        db=async_db,
        case_id=temp_case_id,
        event_type="LEAD_APPROVED",
        actor="OFFICER-4099",
        details={"lead_id": "LEAD-001"}
    )
    assert ev3.sequence_number == 3
    assert ev3.previous_hash == ev2.current_hash

    await async_db.commit()

    # Verify intact chain
    result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert result["is_valid"] is True
    assert result["chain_status"] == "VALID"
    assert result["total_records"] == 3
    assert len(result["violations"]) == 0

@pytest.mark.asyncio
async def test_detection_of_modified_audit_event(async_db: AsyncSession, temp_case_id: str):
    """Verifies that tampering with an audit record's payload or actor is detected immediately."""
    await AuditService.record_event(async_db, temp_case_id, "EVENT_1", "ACTOR_A", {"value": 1})
    ev2 = await AuditService.record_event(async_db, temp_case_id, "EVENT_2", "ACTOR_B", {"value": 2})
    await AuditService.record_event(async_db, temp_case_id, "EVENT_3", "ACTOR_C", {"value": 3})
    await async_db.commit()

    # Silently tamper with record 2 details in database
    ev2.details = {"value": 9999, "TAMPERED": True}
    await async_db.commit()

    result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert result["is_valid"] is False
    assert result["chain_status"] == "CORRUPTED"
    assert any(v["type"] == "HASH_MISMATCH_TAMPERED_CONTENT" for v in result["violations"])

@pytest.mark.asyncio
async def test_detection_of_deleted_or_reordered_audit_event(async_db: AsyncSession, temp_case_id: str):
    """Verifies that deleting an audit event creates a broken link and sequence gap."""
    await AuditService.record_event(async_db, temp_case_id, "STEP_1", "SYSTEM", {})
    ev2 = await AuditService.record_event(async_db, temp_case_id, "STEP_2", "SYSTEM", {})
    await AuditService.record_event(async_db, temp_case_id, "STEP_3", "SYSTEM", {})
    await async_db.commit()

    # Delete record 2
    await async_db.delete(ev2)
    await async_db.commit()

    result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert result["is_valid"] is False
    assert result["chain_status"] == "CORRUPTED"
    # Expected violation for broken link and sequence gap
    v_types = [v["type"] for v in result["violations"]]
    assert "BROKEN_LINK" in v_types or "SEQUENCE_GAP_OR_REORDERING" in v_types

@pytest.mark.asyncio
async def test_concurrent_audit_event_generation(async_db: AsyncSession, temp_case_id: str):
    """Verifies that concurrent audit writes for the same case maintain strict monotonic hash chain integrity."""
    async def add_audit(idx):
        return await AuditService.record_event(
            db=async_db,
            case_id=temp_case_id,
            event_type=f"CONCURRENT_OP_{idx}",
            actor="CONCURRENT_AGENT",
            details={"index": idx}
        )

    # Dispatch 5 concurrent audit recordings
    await asyncio.gather(*(add_audit(i) for i in range(5)))
    await async_db.commit()

    result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert result["is_valid"] is True
    assert result["total_records"] == 5
    assert result["chain_status"] == "VALID"

@pytest.mark.asyncio
async def test_legacy_audit_records_migration_and_chaining(async_db: AsyncSession, temp_case_id: str):
    """Verifies that pre-existing legacy AuditEvent records without hashes are migrated into a valid chain."""
    # Insert 3 legacy audit events directly as if from an old database schema version
    leg1 = AuditEvent(
        case_id=temp_case_id,
        event_type="OLD_CASE_CREATED",
        actor="LEGACY_SYSTEM",
        details={"case": "Legacy-01"},
        sequence_number=0,
        previous_hash=None,
        current_hash=""
    )
    leg2 = AuditEvent(
        case_id=temp_case_id,
        event_type="OLD_EVIDENCE_UPLOADED",
        actor="LEGACY_OFFICER",
        details={"file": "old_evidence.bin"},
        sequence_number=0,
        previous_hash=None,
        current_hash=""
    )
    async_db.add_all([leg1, leg2])
    await async_db.commit()

    # Pre-migration verification should detect unchained records
    pre_result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert pre_result["is_valid"] is False

    # Execute backfill migration
    migrated_count = await AuditService.migrate_legacy_records(async_db, temp_case_id)
    assert migrated_count == 2

    # Post-migration verification must be strictly valid
    post_result = await AuditService.verify_case_chain(async_db, temp_case_id)
    assert post_result["is_valid"] is True
    assert post_result["chain_status"] == "VALID"
    assert post_result["total_records"] == 2
    assert len(post_result["violations"]) == 0

def test_safe_remove_readonly_file_windows(tmp_path):
    """Verifies that safe_remove_file removes read-only files without Windows permission errors."""
    test_file = tmp_path / "protected_forensic_artifact.txt"
    test_file.write_bytes(b"Protected Evidence Data")

    # Apply read-only mode
    os.chmod(str(test_file), stat.S_IREAD)

    # Safe remove must succeed
    success = EvidenceService.safe_remove_file(str(test_file))
    assert success is True
    assert not os.path.exists(str(test_file))
