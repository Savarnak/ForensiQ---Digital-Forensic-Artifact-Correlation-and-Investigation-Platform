"""
Phase 4: Neon PostgreSQL & Neon Object Storage (S3-Compatible) Integration Tests.

Covers:
1. Neon URL normalization (channel_binding removal, sslmode -> ssl, postgres:// -> postgresql+asyncpg://).
2. Fail-closed production validation for S3 settings & SQLite default compatibility.
3. S3 object upload, download, local cache reconstruction, and working-copy creation.
4. SHA-256 verification, HASH_MISMATCH rejection, 404 NoSuchKey, and 403 AccessDenied handling.
5. CASE-003 upload_manifest_to_s3 idempotency and hash-conflict protection.
"""
import hashlib
import io
from pathlib import Path
import uuid
from botocore.exceptions import ClientError
from fastapi import UploadFile
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings, settings
from app.core.database import Base
from app.models.case import Case
from app.services.evidence_service import EvidenceService
from scripts.migrate_case003_to_postgres import (
    CASE_003_ID,
    export_case_bundle,
    upload_manifest_to_s3,
)

SOURCE_DB = Path(__file__).resolve().parents[3] / "argus_local.db"


class _MockBody:
    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data


class _MockS3Client:
    def __init__(self, deny_access: bool = False):
        self.objects: dict[tuple[str, str], bytes] = {}
        self.deny_access = deny_access

    def put_object(self, Bucket: str, Key: str, Body: bytes, **kwargs):
        if self.deny_access:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, "PutObject")
        self.objects[(Bucket, Key)] = Body
        return {"ETag": hashlib.md5(Body).hexdigest()}

    def head_object(self, Bucket: str, Key: str):
        if self.deny_access:
            raise ClientError({"Error": {"Code": "403", "Message": "Forbidden"}}, "HeadObject")
        if (Bucket, Key) not in self.objects:
            raise ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject")
        return {"ContentLength": len(self.objects[(Bucket, Key)])}

    def get_object(self, Bucket: str, Key: str):
        if self.deny_access:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, "GetObject")
        if (Bucket, Key) not in self.objects:
            raise ClientError({"Error": {"Code": "NoSuchKey", "Message": "The specified key does not exist."}}, "GetObject")
        return {"Body": _MockBody(self.objects[(Bucket, Key)])}


def test_neon_url_normalization_and_s3_production_config():
    neon_url = (
        "postgresql://neondb_owner:secretpass@ep-soft-bread-pooler.us-east-1.aws.neon.tech/"
        "neondb?sslmode=require&channel_binding=require"
    )
    normalized = Settings.normalize_database_url(neon_url)
    assert normalized == (
        "postgresql+asyncpg://neondb_owner:secretpass@ep-soft-bread-pooler.us-east-1.aws.neon.tech/"
        "neondb?ssl=require"
    )
    assert "channel_binding" not in normalized

    # Local dev defaults remain SQLite + local filesystem
    dev_cfg = Settings(_env_file=None, ENV="development")
    assert dev_cfg.EVIDENCE_STORAGE_BACKEND == "local"
    assert dev_cfg.get_database_url().startswith("sqlite+aiosqlite:///")

    # Production with S3 backend enabled but missing credentials fails closed
    with pytest.raises(ValueError, match="Missing S3 configuration"):
        Settings(
            _env_file=None,
            ENV="production",
            DEBUG=False,
            JWT_SECRET_KEY="x" * 48,
            ALLOWED_ORIGINS="https://savarnak.github.io",
            DATABASE_URL=neon_url,
            EVIDENCE_STORAGE_BACKEND="s3",
        )


@pytest.mark.asyncio
async def test_s3_upload_download_cache_integrity_and_error_cases(tmp_path, monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    mock_s3 = _MockS3Client()
    cache_dir = tmp_path / "s3_cache"
    work_dir = tmp_path / "working_copies"

    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_BACKEND", "s3")
    monkeypatch.setattr(settings, "S3_BUCKET_NAME", "forensiq-test-bucket")
    monkeypatch.setattr(settings, "EVIDENCE_CACHE_PATH", str(cache_dir))
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(tmp_path / "local_ev"))
    monkeypatch.setattr(EvidenceService, "_get_s3_client", staticmethod(lambda: mock_s3))

    try:
        async with session_factory() as db:
            case_id = str(uuid.uuid4())
            db.add(Case(id=case_id, case_number=f"CASE-{case_id[:8]}", title="Neon S3 Test"))
            await db.commit()

            payload = b"Sep 11 10:00:00 ubuntu sshd[10]: Accepted publickey for student\n"
            expected_sha = hashlib.sha256(payload).hexdigest()
            upload = UploadFile(file=io.BytesIO(payload), filename="../auth.log")

            ev = await EvidenceService.upload_evidence(db, case_id, "LOG", upload)
            assert ev.file_path.startswith(f"cases/{case_id}/evidence/")
            assert ev.file_path.endswith("_auth.log")
            assert ev.hash_sha256 == expected_sha
            assert ("forensiq-test-bucket", ev.file_path) in mock_s3.objects

            # 1. Read & reconstruct cache from S3
            text, meta = EvidenceService.read_text_artifact(
                {
                    "id": ev.id,
                    "file_name": ev.file_name,
                    "file_path": ev.file_path,
                    "hash_sha256": ev.hash_sha256,
                }
            )
            assert text == payload.decode("utf-8")
            assert meta["status"] == "OK"

            # 2. Verify integrity & working copy creation
            integrity = await EvidenceService.verify_evidence_integrity(db, ev.id)
            assert integrity["is_intact"] is True
            assert integrity["disk_hash"] == expected_sha

            wc_path, wc_valid = EvidenceService.create_working_copy(ev, working_dir=str(work_dir))
            assert wc_valid is True
            assert Path(wc_path).read_bytes() == payload

            # 3. Wipe local cache & verify re-hydration from S3
            for p in cache_dir.rglob("*"):
                if p.is_file():
                    p.unlink()
            rehydrated_text, rehydrated_meta = EvidenceService.read_text_artifact(
                {
                    "id": ev.id,
                    "file_name": ev.file_name,
                    "file_path": ev.file_path,
                    "hash_sha256": ev.hash_sha256,
                }
            )
            assert rehydrated_text == payload.decode("utf-8")
            assert rehydrated_meta["status"] == "OK"

            # 4. Tampered S3 object -> HASH_MISMATCH rejected & cache purged
            for p in cache_dir.rglob("*"):
                if p.is_file():
                    p.unlink()
            mock_s3.objects[("forensiq-test-bucket", ev.file_path)] = b"CORRUPTED_BYTES"
            bad_text, bad_meta = EvidenceService.read_text_artifact(
                {
                    "id": ev.id,
                    "file_name": ev.file_name,
                    "file_path": ev.file_path,
                    "hash_sha256": ev.hash_sha256,
                }
            )
            assert bad_text is None
            assert bad_meta["status"] == "MISSING_OR_UNSAFE"

            # 5. Missing object (NoSuchKey)
            miss_text, miss_meta = EvidenceService.read_text_artifact(
                {
                    "id": ev.id,
                    "file_name": "missing.log",
                    "file_path": f"cases/{case_id}/evidence/{ev.id}_missing.log",
                }
            )
            assert miss_text is None
            assert miss_meta["status"] == "MISSING_OR_UNSAFE"

            # 6. Private bucket AccessDenied (403)
            mock_s3.deny_access = True
            denied_text, denied_meta = EvidenceService.read_text_artifact(
                {
                    "id": ev.id,
                    "file_name": "auth.log",
                    "file_path": f"cases/{case_id}/evidence/{ev.id}_auth.log",
                    "hash_sha256": ev.hash_sha256,
                }
            )
            assert denied_text is None
            assert denied_meta["status"] == "MISSING_OR_UNSAFE"
    finally:
        await engine.dispose()


def test_case003_upload_manifest_to_s3_idempotency(tmp_path):
    from tests.unit._case003_synthetic_fixture import build_synthetic_case003_sqlite
    synth_db = build_synthetic_case003_sqlite(tmp_path)

    bundle = export_case_bundle(source_db_path=str(synth_db), case_id=CASE_003_ID)
    manifest = bundle["evidence_manifest"]
    assert len(manifest) == 36

    mock_s3 = _MockS3Client()
    first = upload_manifest_to_s3(manifest, mock_s3, "forensiq-prod-bucket")
    assert len(first) == 36
    assert all(r["status"] == "UPLOADED_AND_VERIFIED" for r in first)

    # Second run is idempotent (verifies remote SHA-256 and skips)
    second = upload_manifest_to_s3(manifest, mock_s3, "forensiq-prod-bucket")
    assert len(second) == 36
    assert all(r["status"] == "SKIPPED_VERIFIED" for r in second)

    # Conflicting existing object hash refuses silent overwrite
    first_key = manifest[0]["object_key"]
    mock_s3.objects[("forensiq-prod-bucket", first_key)] = b"tampered-remote-object"
    with pytest.raises(RuntimeError, match="Refusing to overwrite"):
        upload_manifest_to_s3(manifest, mock_s3, "forensiq-prod-bucket")
