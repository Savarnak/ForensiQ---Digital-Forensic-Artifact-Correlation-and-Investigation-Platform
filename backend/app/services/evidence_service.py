import os
import re
import uuid
import shutil
import hashlib
import stat
from typing import List, Optional, Tuple, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from fastapi import HTTPException, UploadFile, status

from app.models.case import Case
from app.models.evidence import Evidence
from app.services.audit_service import AuditService
from app.core.config import settings
from app.core.logging import logger

# Maximum allowed file upload size (default: 50MB for forensics)
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024

# Allowed forensic artifact types and extensions
ALLOWED_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".webp",
    ".json", ".csv", ".tsv", ".txt", ".log", ".pdf",
    ".eml", ".msg", ".pcap", ".pcapng", ".bin", ".dat"
}

ALLOWED_FILE_TYPES = {
    "IMAGE", "CHAT_LOG", "CALL_LOG", "GPS_LOG", "AUDIO", "DOCUMENT",
    "SOCIAL_MESSAGE", "DEVICE_LOG", "EVENT_LOG", "NETWORK_CAPTURE", "FILE", "LOG"
}

# Known file signatures (magic bytes) for forensic format verification
MAGIC_SIGNATURES = {
    ".jpg": [b"\xFF\xD8\xFF"],
    ".jpeg": [b"\xFF\xD8\xFF"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".gif": [b"GIF87a", b"GIF89a"],
    ".bmp": [b"BM"],
    ".pdf": [b"%PDF-"],
    ".pcap": [b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\n\r\r\n"], # pcap / pcapng
    ".pcapng": [b"\n\r\r\n"],
}

# Dangerous executable / script signatures that must never be ingested as forensic evidence
DISALLOWED_SIGNATURES = [
    (b"MZ", "DOS/PE executable format detected"),
    (b"\x7fELF", "ELF binary executable format detected"),
    (b"<?php", "PHP script detected"),
    (b"#!", "Shell script executable detected"),
]

class EvidenceService:
    @staticmethod
    def validate_file_content_signature(content: bytes, ext: str) -> None:
        """
        Validates content magic bytes against file extension, detects deceptive extensions,
        and blocks executable binary payloads disguised as evidence.
        """
        if not content:
            return

        # Check against blocked executable signatures
        for sig, reason in DISALLOWED_SIGNATURES:
            if content.startswith(sig):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Security violation: Upload rejected. Disallowed executable signature: {reason}."
                )

        # Check matched magic bytes if format defines them
        if ext in MAGIC_SIGNATURES:
            valid_sig = any(content.startswith(magic) for magic in MAGIC_SIGNATURES[ext])
            if not valid_sig:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Security violation: Content does not match expected file signature for extension '{ext}'."
                )

    @staticmethod
    def sanitize_filename(filename: Optional[str]) -> str:
        """Sanitizes user-provided filename, stripping dangerous traversal chars, null bytes, and path delimiters."""
        if not filename:
            return "evidence_file"
        # Extract base name to defeat directory traversal
        base_name = os.path.basename(filename.replace("\\", "/"))
        # Strip null bytes and non-printable chars
        clean_name = re.sub(r'[\x00-\x1f\x7f]', '', base_name)
        # Remove traversal sequences
        clean_name = re.sub(r'\.\.+', '.', clean_name)
        # Whitelist safe characters
        clean_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', clean_name)
        return clean_name.strip("._") or "evidence_file"

    @staticmethod
    def resolve_safe_storage_path(base_dir: str, file_id: str, sanitized_filename: str) -> str:
        """Computes and validates absolute storage path strictly inside base_dir."""
        abs_base = os.path.abspath(base_dir)
        storage_filename = f"{file_id}_{sanitized_filename}"
        target_path = os.path.abspath(os.path.join(abs_base, storage_filename))

        # Guard against path escape
        if not target_path.startswith(abs_base + os.sep) and target_path != abs_base:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security validation error: Invalid storage destination path."
            )
        return target_path

    @staticmethod
    def calculate_file_sha256(file_path: str) -> str:
        """Calculates SHA-256 hash of a file on disk in streaming chunks."""
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()

    @staticmethod
    def safe_remove_file(file_path: str) -> bool:
        """
        Safely removes a file even if marked read-only on Windows,
        ensuring cleanup and error recovery cannot hang or throw Access Denied.
        """
        if not file_path or not os.path.exists(file_path):
            return True
        try:
            # Clear read-only attribute on Windows before deletion
            os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
            os.remove(file_path)
            return True
        except Exception as err:
            logger.warning(f"Error removing file '{file_path}': {err}")
            return False

    @staticmethod
    def set_readonly_protection(file_path: str) -> None:
        """Applies OS read-only permission flags to protect against accidental modification."""
        try:
            current_mode = os.stat(file_path).st_mode
            # Remove write permissions for user, group, and others
            os.chmod(file_path, current_mode & ~stat.S_IWRITE & ~stat.S_IWGRP & ~stat.S_IWOTH)
        except Exception as err:
            logger.warning(f"Failed to set read-only permissions on '{file_path}': {err}")

    @staticmethod
    def create_working_copy(evidence: Evidence, working_dir: Optional[str] = None) -> Tuple[str, bool]:
        """
        Creates an isolated, write-permitted working copy for analysis tools,
        verifying the original evidence SHA-256 beforehand.
        Returns: (working_copy_path, hash_valid)
        """
        original_path = evidence.file_path
        if not os.path.exists(original_path):
            raise FileNotFoundError(f"Original evidence file '{original_path}' not found on storage.")

        # Pre-analysis integrity check
        current_hash = EvidenceService.calculate_file_sha256(original_path)
        is_intact = (current_hash == evidence.hash_sha256)

        if not is_intact:
            logger.error(
                f"INTEGRITY ALERT: Evidence {evidence.id} ({evidence.file_name}) hash mismatch! "
                f"Expected {evidence.hash_sha256}, calculated {current_hash}."
            )

        target_dir = working_dir or os.path.join(settings.EVIDENCE_STORAGE_PATH, "working_copies")
        os.makedirs(target_dir, exist_ok=True)

        working_copy_name = f"work_{evidence.id}_{evidence.file_name}"
        working_copy_path = os.path.join(target_dir, working_copy_name)

        shutil.copy2(original_path, working_copy_path)
        # Ensure working copy is writable for analysis processes
        try:
            os.chmod(working_copy_path, stat.S_IREAD | stat.S_IWRITE)
        except Exception:
            pass

        return working_copy_path, is_intact

    @staticmethod
    async def upload_evidence(
        db: AsyncSession,
        case_id: str,
        file_type: str,
        file: UploadFile
    ) -> Evidence:
        # 1. Validate Target Case
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target case not found.")

        # 2. Validate File Type
        norm_file_type = file_type.strip().upper()
        if norm_file_type not in ALLOWED_FILE_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported evidence file type '{file_type}'. Allowed types: {sorted(list(ALLOWED_FILE_TYPES))}"
            )

        # 3. Sanitize Filename & Validate Extension
        sanitized_filename = EvidenceService.sanitize_filename(file.filename)
        _, ext = os.path.splitext(sanitized_filename.lower())
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File extension '{ext}' is not permitted for forensic artifact ingestion."
            )

        # 4. Read Content with Size Limit Enforcement
        content = await file.read()
        if len(content) > MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed limit of {MAX_FILE_SIZE_BYTES // (1024 * 1024)}MB."
            )

        if len(content) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Empty file uploaded. Forensic artifacts must contain non-zero bytes."
            )

        # 4b. Validate File Signature / Magic Bytes
        EvidenceService.validate_file_content_signature(content, ext)

        # 5. Ingestion SHA-256 Hash Calculation
        ingestion_hash = hashlib.sha256(content).hexdigest()

        # 6. Resolve Safe Destination Path
        os.makedirs(settings.EVIDENCE_STORAGE_PATH, exist_ok=True)
        file_id = str(uuid.uuid4())
        saved_filepath = EvidenceService.resolve_safe_storage_path(
            settings.EVIDENCE_STORAGE_PATH, file_id, sanitized_filename
        )

        # 7. Write to Disk
        with open(saved_filepath, "wb") as f:
            f.write(content)

        # 8. Post-Storage Integrity Verification
        stored_hash = EvidenceService.calculate_file_sha256(saved_filepath)
        if stored_hash != ingestion_hash:
            # Storage corruption detected; remove corrupted file immediately using safe cleanup
            EvidenceService.safe_remove_file(saved_filepath)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Forensic integrity failure: Stored file hash does not match ingestion hash."
            )

        # 9. Apply Read-Only Safeguard on Master Evidence File
        EvidenceService.set_readonly_protection(saved_filepath)

        # 10. Persist Record in Database
        evidence = Evidence(
            id=file_id,
            case_id=case_id,
            file_name=sanitized_filename,
            file_path=saved_filepath,
            file_type=norm_file_type,
            mime_type=file.content_type,
            hash_sha256=stored_hash,
            file_size_bytes=str(len(content)),
            extracted_metadata={}
        )
        db.add(evidence)

        # 11. Record Cryptographically Chained Audit Event
        await AuditService.record_event(
            db=db,
            case_id=case_id,
            event_type="EVIDENCE_UPLOADED",
            actor="INVESTIGATOR",
            details={
                "evidence_id": file_id,
                "file_name": sanitized_filename,
                "file_type": norm_file_type,
                "sha256": stored_hash,
                "size_bytes": len(content)
            }
        )

        await db.commit()
        await db.refresh(evidence)
        return evidence

    @staticmethod
    async def get_evidence_by_case(db: AsyncSession, case_id: str) -> List[Evidence]:
        result = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
        return result.scalars().all()

    @staticmethod
    async def verify_evidence_integrity(db: AsyncSession, evidence_id: str) -> Dict[str, Any]:
        """Validates that evidence stored on disk matches its database registered hash."""
        result = await db.execute(select(Evidence).filter(Evidence.id == evidence_id))
        ev = result.scalars().first()
        if not ev:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")

        if not os.path.exists(ev.file_path):
            return {
                "evidence_id": ev.id,
                "file_name": ev.file_name,
                "is_intact": False,
                "error": "Evidence file missing from storage repository.",
                "stored_hash": ev.hash_sha256,
                "disk_hash": None
            }

        disk_hash = EvidenceService.calculate_file_sha256(ev.file_path)
        is_intact = (disk_hash == ev.hash_sha256)

        return {
            "evidence_id": ev.id,
            "file_name": ev.file_name,
            "is_intact": is_intact,
            "stored_hash": ev.hash_sha256,
            "disk_hash": disk_hash,
            "verification_status": "VERIFIED_INTACT" if is_intact else "TAMPERED_OR_CORRUPT"
        }
