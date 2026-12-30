import asyncio
import os
import ntpath
import re
import uuid
import shutil
import hashlib
import stat
import tempfile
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
    ".eml", ".msg", ".pcap", ".pcapng", ".bin", ".dat",
    ".wav", ".mp3", ".flac", ".ogg", ".opus", ".m4a", ".aac"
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
    def _is_s3_backend() -> bool:
        return (settings.EVIDENCE_STORAGE_BACKEND or "local").strip().lower() == "s3"

    @staticmethod
    def build_case_scoped_object_key(
        case_id: str,
        file_id: str,
        filename: str,
        category: str = "evidence",
    ) -> str:
        """Builds a validated, case-isolated S3 object key under cases/{case_id}/{category}/."""
        cid = str(case_id or "").strip()
        fid = str(file_id or "").strip()
        cat = re.sub(r"[^a-zA-Z0-9_-]", "", str(category or "evidence").strip().lower()) or "evidence"
        if not cid or "/" in cid or "\\" in cid or ".." in cid:
            raise ValueError(f"Invalid case_id for S3 object key: '{case_id}'")
        if not fid or "/" in fid or "\\" in fid or ".." in fid:
            raise ValueError(f"Invalid file_id for S3 object key: '{file_id}'")
        clean_name = EvidenceService.sanitize_filename(filename)
        return f"cases/{cid}/{cat}/{fid}_{clean_name}"

    @staticmethod
    def validate_object_key_ownership(object_key: str, case_id: Optional[str] = None) -> bool:
        """
        Validates that an S3 object key has no path traversal or empty segments,
        and (when case_id is given) strictly belongs to cases/{case_id}/...
        """
        raw = str(object_key or "").strip()
        if not raw or "\\" in raw or raw.startswith("/") or "\x00" in raw:
            return False
        parts = raw.split("/")
        if any(p in ("", ".", "..") for p in parts):
            return False
        if case_id is not None:
            expected_cid = str(case_id).strip()
            if not expected_cid or len(parts) < 4:
                return False
            if parts[0] != "cases" or parts[1] != expected_cid:
                logger.warning(
                    f"Security rejection: S3 object key '{raw}' does not belong to case '{expected_cid}'."
                )
                return False
        return True

    @staticmethod
    def is_metadata_only_evidence(ev_or_path: Any) -> bool:
        """Returns True if an evidence record or path represents metadata-only non-uploaded storage."""
        if isinstance(ev_or_path, str):
            return ev_or_path.strip().lower().startswith("metadata-only://")
        if isinstance(ev_or_path, dict):
            fpath = str(ev_or_path.get("file_path") or ev_or_path.get("source_path") or "").strip().lower()
            if fpath.startswith("metadata-only://"):
                return True
            meta = ev_or_path.get("extracted_metadata") if isinstance(ev_or_path.get("extracted_metadata"), dict) else {}
            if meta.get("storage_tier") == "METADATA_ONLY":
                return True
            if meta.get("upload_eligible") is False:
                return True
        return False

    @staticmethod
    def is_s3_object_key(path_value: Optional[str]) -> bool:
        """Returns True if path_value matches the repository's case-scoped S3 key convention."""
        s = str(path_value or "").strip()
        return s.startswith("cases/") and EvidenceService.validate_object_key_ownership(s)

    @staticmethod
    def _get_s3_client():
        import boto3
        from botocore.config import Config

        endpoint_url = (settings.S3_ENDPOINT_URL or "").strip().rstrip("/") or None
        region_name = (settings.S3_REGION or "").strip() or "us-east-1"
        access_key = (settings.S3_ACCESS_KEY_ID or "").strip() or None
        secret_key = (settings.S3_SECRET_ACCESS_KEY or "").strip() or None

        return boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=region_name,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
            ),
        )

    @staticmethod
    def _validate_identity_match(basename: str, expected_filename: Optional[str], evidence_id: Optional[str]) -> bool:
        if not basename:
            return False
        if evidence_id and "_" in basename:
            prefix, remainder = basename.split("_", 1)
            # Only treat basename as "{uuid}_{filename}" when prefix is a 36-char UUID-like token
            if len(prefix) == 36:
                if prefix != evidence_id:
                    logger.warning(f"Security rejection: Evidence ID '{evidence_id}' mismatch with path prefix '{prefix}'.")
                    return False
                if expected_filename:
                    exp_low = expected_filename.strip().lower()
                    clean_exp = EvidenceService.sanitize_filename(expected_filename).lower()
                    if remainder.lower() not in (exp_low, clean_exp):
                        logger.warning(f"Security rejection: Filename mismatch '{remainder}' != '{expected_filename}'.")
                        return False
                return True
            if expected_filename:
                exp_low = expected_filename.strip().lower()
                clean_exp = EvidenceService.sanitize_filename(expected_filename).lower()
                if basename.lower() not in (exp_low, clean_exp):
                    logger.warning(f"Security rejection: Filename mismatch '{basename}' != '{expected_filename}'.")
                    return False
        elif expected_filename and basename.lower() != expected_filename.strip().lower():
            clean_exp = EvidenceService.sanitize_filename(expected_filename).lower()
            if not (basename.lower() == clean_exp or basename.lower().endswith("_" + clean_exp)):
                return False
        return True

    @staticmethod
    def download_s3_object_to_cache(
        object_key: str,
        expected_sha256: Optional[str] = None,
        evidence_id: Optional[str] = None,
        expected_filename: Optional[str] = None,
        case_id: Optional[str] = None,
        chunk_size: int = 65536,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        Streams an S3 object in bounded chunks into a temporary file inside EVIDENCE_CACHE_PATH,
        computes SHA-256 incrementally, verifies expected integrity, and atomically promotes
        the verified file via os.replace(). Removes incomplete or mismatched temp files safely.
        Never substitutes another file on 404/403, ownership mismatch, or hash mismatch.
        """
        normalized_key = str(object_key or "").replace("\\", "/").lstrip("/")
        parts = [p for p in normalized_key.split("/") if p]
        if not parts or ".." in parts:
            return None, {"status": "MISSING_OR_UNSAFE", "resolved_path": None}

        if case_id is not None and not EvidenceService.validate_object_key_ownership(normalized_key, case_id):
            return None, {
                "status": "CROSS_CASE_OR_UNSAFE_KEY",
                "resolved_path": None,
                "case_id": case_id,
                "object_key": normalized_key,
            }

        basename = parts[-1]
        if not EvidenceService._validate_identity_match(basename, expected_filename, evidence_id):
            return None, {"status": "MISSING_OR_UNSAFE", "resolved_path": None}

        cache_base = os.path.abspath(settings.EVIDENCE_CACHE_PATH)
        os.makedirs(cache_base, exist_ok=True)
        cached_path = os.path.abspath(os.path.join(cache_base, *parts))
        if not (cached_path.startswith(cache_base + os.sep) or cached_path == cache_base):
            return None, {"status": "MISSING_OR_UNSAFE", "resolved_path": None}

        exp_sha_norm = str(expected_sha256).strip().lower() if expected_sha256 else None
        if os.path.isfile(cached_path):
            disk_hash = EvidenceService.calculate_file_sha256(cached_path).lower()
            if not exp_sha_norm or disk_hash == exp_sha_norm:
                return cached_path, {
                    "status": "OK",
                    "resolved_path": cached_path,
                    "cache_hit": True,
                    "disk_sha256": disk_hash,
                    "size_bytes": os.path.getsize(cached_path),
                    "hash_verified": bool(exp_sha_norm),
                }
            EvidenceService.safe_remove_file(cached_path)

        target_dir = os.path.dirname(cached_path)
        os.makedirs(target_dir, exist_ok=True)
        tmp_path: Optional[str] = None
        bytes_written = 0
        hasher = hashlib.sha256()
        eff_chunk = max(4096, int(chunk_size or 65536))

        try:
            s3 = EvidenceService._get_s3_client()
            resp = s3.get_object(Bucket=settings.S3_BUCKET_NAME, Key=normalized_key)
            body = resp["Body"]

            fd, tmp_path = tempfile.mkstemp(prefix=".part_", suffix=".tmp", dir=target_dir)
            with os.fdopen(fd, "wb") as tmp_f:
                if hasattr(body, "iter_chunks"):
                    for chunk in body.iter_chunks(chunk_size=eff_chunk):
                        if not chunk:
                            continue
                        tmp_f.write(chunk)
                        hasher.update(chunk)
                        bytes_written += len(chunk)
                else:
                    try:
                        while True:
                            chunk = body.read(eff_chunk)
                            if not chunk:
                                break
                            tmp_f.write(chunk)
                            hasher.update(chunk)
                            bytes_written += len(chunk)
                    except TypeError:
                        # Backward compatibility for simple mock bodies implementing read(self) -> bytes
                        chunk = body.read()
                        if chunk:
                            tmp_f.write(chunk)
                            hasher.update(chunk)
                            bytes_written += len(chunk)
                tmp_f.flush()
            if hasattr(body, "close"):
                try:
                    body.close()
                except Exception:
                    pass
        except Exception as err:
            if tmp_path:
                EvidenceService.safe_remove_file(tmp_path)
            logger.warning(f"S3 streaming retrieval failed for '{normalized_key}': {err}")
            return None, {"status": "MISSING_OR_UNSAFE", "resolved_path": None, "error": str(err)}

        disk_hash = hasher.hexdigest().lower()
        if exp_sha_norm and disk_hash != exp_sha_norm:
            if tmp_path:
                EvidenceService.safe_remove_file(tmp_path)
            logger.error(
                f"INTEGRITY ALERT: S3 object '{normalized_key}' hash mismatch! "
                f"Expected {exp_sha_norm}, got {disk_hash}."
            )
            return None, {
                "status": "HASH_MISMATCH",
                "resolved_path": None,
                "expected_sha256": exp_sha_norm,
                "disk_sha256": disk_hash,
            }

        try:
            os.replace(tmp_path, cached_path)
        except OSError as err:
            if tmp_path:
                EvidenceService.safe_remove_file(tmp_path)
            logger.error(f"Failed atomic cache promotion for '{normalized_key}': {err}")
            return None, {"status": "CACHE_WRITE_ERROR", "resolved_path": None, "error": str(err)}

        return cached_path, {
            "status": "OK",
            "resolved_path": cached_path,
            "cache_hit": False,
            "disk_sha256": disk_hash,
            "size_bytes": bytes_written,
            "hash_verified": bool(exp_sha_norm),
        }

    @staticmethod
    def resolve_accessible_path(
        file_path: str,
        expected_filename: Optional[str] = None,
        evidence_id: Optional[str] = None,
        expected_sha256: Optional[str] = None,
    ) -> Optional[str]:
        """
        Resolves an evidence file path safely across OS environments and S3 object storage
        without path traversal or silent substitution of another artifact.
        """
        if not file_path:
            return None
        normalized_slashes = str(file_path).replace("\\", "/")
        path_parts = [p for p in normalized_slashes.split("/") if p]
        if ".." in path_parts:
            logger.warning(f"Security rejection: Path traversal segment detected in evidence path '{file_path}'.")
            return None

        if os.path.exists(file_path) and os.path.isfile(file_path):
            return file_path

        basename = ntpath.basename(normalized_slashes)
        if not EvidenceService._validate_identity_match(basename, expected_filename, evidence_id):
            return None

        abs_base = os.path.abspath(settings.EVIDENCE_STORAGE_PATH)
        candidate = os.path.abspath(os.path.join(abs_base, basename))
        if (candidate.startswith(abs_base + os.sep) or candidate == abs_base) and os.path.isfile(candidate):
            return candidate

        if EvidenceService._is_s3_backend():
            cached_path, _ = EvidenceService.download_s3_object_to_cache(
                normalized_slashes,
                expected_sha256=expected_sha256,
                evidence_id=evidence_id,
                expected_filename=expected_filename,
            )
            return cached_path

        return None

    @staticmethod
    def read_text_artifact(
        ev: Dict[str, Any],
        allow_placeholder_name_fallback: bool = False,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        Centralized safe text artifact reader for forensic engines and orchestration agents.
        Enforces path safety, rejects traversal, preserves missing-file behavior without
        substituting another artifact, and verifies SHA-256 whenever hash_sha256 is provided.
        """
        cached = ev.get("text_content") or ev.get("extracted_text") or ""
        fname = ev.get("file_name") or ev.get("filename")
        if cached and not (allow_placeholder_name_fallback and fname and cached == fname):
            return cached, {"status": "CACHED"}

        if EvidenceService.is_metadata_only_evidence(ev):
            return None, {"status": "METADATA_ONLY_NOT_UPLOADED", "resolved_path": None}

        fpath = ev.get("file_path") or ""
        if not fpath:
            return None, {"status": "NO_PATH"}

        ev_id = ev.get("id") or ev.get("evidence_id")
        resolved = EvidenceService.resolve_accessible_path(
            fpath,
            expected_filename=fname,
            evidence_id=ev_id,
            expected_sha256=ev.get("hash_sha256"),
        )
        if not resolved:
            logger.warning(f"Evidence file missing or blocked from unsafe path: '{fpath}' (id={ev_id})")
            return None, {"status": "MISSING_OR_UNSAFE", "resolved_path": None}

        expected_hash = ev.get("hash_sha256")
        if expected_hash:
            disk_hash = EvidenceService.calculate_file_sha256(resolved)
            if disk_hash != expected_hash:
                logger.error(
                    f"INTEGRITY ALERT: Evidence {ev_id or fname} hash mismatch on read! "
                    f"Expected {expected_hash}, got {disk_hash}."
                )
                return None, {
                    "status": "HASH_MISMATCH",
                    "resolved_path": resolved,
                    "expected_sha256": expected_hash,
                    "disk_sha256": disk_hash,
                }

        try:
            with open(resolved, "r", encoding="utf-8", errors="ignore") as f:
                return f.read(), {"status": "OK", "resolved_path": resolved}
        except Exception as err:
            logger.warning(f"Failed to read evidence file '{resolved}': {err}")
            return None, {"status": "READ_ERROR", "error": str(err)}

    @staticmethod
    def resolve_local_binary_path(
        file_path: str,
        expected_filename: Optional[str] = None,
        evidence_id: Optional[str] = None,
        allowed_roots: Optional[List[str]] = None,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        Resolves a local forensic binary file path strictly read-only without calling S3.
        Enforces path traversal rejection, optional allowed-root confinement, and identity checks.
        """
        if not file_path:
            return None, {"status": "NO_PATH", "resolved_path": None}

        normalized = str(file_path).replace("\\", "/")
        parts = [p for p in normalized.split("/") if p]
        if ".." in parts:
            logger.warning(f"Security rejection: Path traversal segment detected in local binary path '{file_path}'.")
            return None, {"status": "UNSAFE_PATH", "resolved_path": None}

        candidate = os.path.abspath(file_path)
        if allowed_roots:
            abs_roots = [os.path.abspath(r) for r in allowed_roots]
            in_root = any(
                candidate == root or candidate.startswith(root + os.sep)
                for root in abs_roots
            )
            if not in_root:
                logger.warning(f"Security rejection: Local binary path '{candidate}' outside allowed roots.")
                return None, {"status": "UNSAFE_PATH", "resolved_path": None}

        if not os.path.isfile(candidate):
            # Fallback strictly within local EVIDENCE_STORAGE_PATH (never S3)
            basename = ntpath.basename(normalized)
            if not EvidenceService._validate_identity_match(basename, expected_filename, evidence_id):
                return None, {"status": "IDENTITY_MISMATCH", "resolved_path": None}
            abs_base = os.path.abspath(settings.EVIDENCE_STORAGE_PATH)
            storage_candidate = os.path.abspath(os.path.join(abs_base, basename))
            if (storage_candidate.startswith(abs_base + os.sep) or storage_candidate == abs_base) and os.path.isfile(storage_candidate):
                candidate = storage_candidate
            else:
                return None, {"status": "MISSING", "resolved_path": None}
        else:
            basename = os.path.basename(candidate)
            if (expected_filename or evidence_id) and not EvidenceService._validate_identity_match(
                basename, expected_filename, evidence_id
            ):
                return None, {"status": "IDENTITY_MISMATCH", "resolved_path": None}

        return candidate, {"status": "OK", "resolved_path": candidate}

    @staticmethod
    def read_binary_artifact(
        ev: Dict[str, Any],
        max_bytes: int = 16 * 1024 * 1024,
        allowed_roots: Optional[List[str]] = None,
    ) -> Tuple[Optional[bytes], Dict[str, Any]]:
        """
        Minimal binary-safe, read-only local evidence reader with SHA-256 verification
        and bounded memory enforcement. Does NOT modify or invoke S3 retrieval.
        """
        fpath = ev.get("file_path") or ev.get("source_path") or ""
        fname = ev.get("file_name") or ev.get("filename")
        ev_id = ev.get("id") or ev.get("evidence_id")
        expected_hash = ev.get("hash_sha256") or ev.get("sha256")

        resolved, meta = EvidenceService.resolve_local_binary_path(
            fpath,
            expected_filename=fname,
            evidence_id=ev_id,
            allowed_roots=allowed_roots,
        )
        if not resolved:
            return None, meta

        try:
            file_size = os.path.getsize(resolved)
        except OSError as err:
            return None, {"status": "READ_ERROR", "resolved_path": resolved, "error": str(err)}

        if file_size > max_bytes:
            return None, {
                "status": "TOO_LARGE_FOR_MEMORY_READ",
                "resolved_path": resolved,
                "size_bytes": file_size,
                "max_bytes": max_bytes,
            }

        try:
            disk_hash = EvidenceService.calculate_file_sha256(resolved)
            if expected_hash and disk_hash.lower() != str(expected_hash).lower():
                logger.error(
                    f"INTEGRITY ALERT: Binary evidence {ev_id or fname} hash mismatch! "
                    f"Expected {expected_hash}, got {disk_hash}."
                )
                return None, {
                    "status": "HASH_MISMATCH",
                    "resolved_path": resolved,
                    "expected_sha256": expected_hash,
                    "disk_sha256": disk_hash,
                }
            with open(resolved, "rb") as f:
                data = f.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, {
                    "status": "TOO_LARGE_FOR_MEMORY_READ",
                    "resolved_path": resolved,
                    "max_bytes": max_bytes,
                }
            return data, {
                "status": "OK",
                "resolved_path": resolved,
                "size_bytes": len(data),
                "disk_sha256": disk_hash,
                "hash_verified": bool(expected_hash),
            }
        except OSError as err:
            logger.warning(f"Failed to read binary evidence file '{resolved}': {err}")
            return None, {"status": "READ_ERROR", "resolved_path": resolved, "error": str(err)}

    @staticmethod
    def open_s3_binary_verified(
        ev: Dict[str, Any],
        case_id: Optional[str] = None,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        Streams a case-scoped S3 binary artifact into EVIDENCE_CACHE_PATH with incremental
        SHA-256 verification and atomic cache promotion. Rejects cross-case object keys.
        """
        if EvidenceService.is_metadata_only_evidence(ev):
            return None, {"status": "METADATA_ONLY_NOT_UPLOADED", "resolved_path": None}

        object_key = str(ev.get("object_key") or ev.get("file_path") or "").strip()
        ev_case_id = case_id or ev.get("case_id")
        if not object_key:
            return None, {"status": "NO_PATH", "resolved_path": None}
        if not EvidenceService.validate_object_key_ownership(object_key, ev_case_id):
            return None, {
                "status": "CROSS_CASE_OR_UNSAFE_KEY",
                "resolved_path": None,
                "case_id": ev_case_id,
                "object_key": object_key,
            }
        return EvidenceService.download_s3_object_to_cache(
            object_key=object_key,
            expected_sha256=ev.get("hash_sha256") or ev.get("sha256"),
            evidence_id=ev.get("id") or ev.get("evidence_id"),
            expected_filename=ev.get("file_name") or ev.get("filename"),
            case_id=ev_case_id,
        )

    @staticmethod
    def open_binary_artifact_verified(
        ev: Dict[str, Any],
        allowed_roots: Optional[List[str]] = None,
        allow_s3: bool = False,
        case_id: Optional[str] = None,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        Validates local binary path (or case-scoped S3 object when allow_s3=True) and
        streaming SHA-256 without loading the file into RAM.
        Returns (resolved_path, metadata) so streaming parsers (e.g., PCAP) can open 'rb' safely.
        """
        fpath = ev.get("file_path") or ev.get("source_path") or ""
        fname = ev.get("file_name") or ev.get("filename")
        ev_id = ev.get("id") or ev.get("evidence_id")
        expected_hash = ev.get("hash_sha256") or ev.get("sha256")

        if allow_s3 and EvidenceService.is_s3_object_key(fpath) and not os.path.isfile(fpath):
            return EvidenceService.open_s3_binary_verified(ev, case_id=case_id)

        resolved, meta = EvidenceService.resolve_local_binary_path(
            fpath,
            expected_filename=fname,
            evidence_id=ev_id,
            allowed_roots=allowed_roots,
        )
        if not resolved:
            if allow_s3 and EvidenceService._is_s3_backend() and EvidenceService.is_s3_object_key(fpath):
                return EvidenceService.open_s3_binary_verified(ev, case_id=case_id)
            return None, meta

        try:
            file_size = os.path.getsize(resolved)
            disk_hash = EvidenceService.calculate_file_sha256(resolved)
        except OSError as err:
            return None, {"status": "READ_ERROR", "resolved_path": resolved, "error": str(err)}

        if expected_hash and disk_hash.lower() != str(expected_hash).lower():
            logger.error(
                f"INTEGRITY ALERT: Binary evidence {ev_id or fname} hash mismatch! "
                f"Expected {expected_hash}, got {disk_hash}."
            )
            return None, {
                "status": "HASH_MISMATCH",
                "resolved_path": resolved,
                "expected_sha256": expected_hash,
                "disk_sha256": disk_hash,
            }

        return resolved, {
            "status": "OK",
            "resolved_path": resolved,
            "size_bytes": file_size,
            "disk_sha256": disk_hash,
            "hash_verified": bool(expected_hash),
        }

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
        original_path = EvidenceService.resolve_accessible_path(
            evidence.file_path,
            expected_filename=evidence.file_name,
            evidence_id=evidence.id,
            expected_sha256=evidence.hash_sha256,
        )
        if not original_path:
            raise FileNotFoundError(f"Original evidence file '{evidence.file_path}' not found on storage.")

        # Pre-analysis integrity check (case-insensitive hex comparison)
        current_hash = EvidenceService.calculate_file_sha256(original_path)
        is_intact = (current_hash.lower() == (evidence.hash_sha256 or "").strip().lower())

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

        # 6. Resolve Safe Destination Path & Persist Bytes (Local or S3 Object Storage)
        file_id = str(uuid.uuid4())
        if EvidenceService._is_s3_backend():
            object_key = EvidenceService.build_case_scoped_object_key(
                case_id=case_id,
                file_id=file_id,
                filename=sanitized_filename,
                category="evidence",
            )
            s3 = EvidenceService._get_s3_client()
            await asyncio.to_thread(
                s3.put_object,
                Bucket=settings.S3_BUCKET_NAME,
                Key=object_key,
                Body=content,
                ContentType=file.content_type or "application/octet-stream",
            )
            saved_filepath = object_key
            stored_hash = ingestion_hash
        else:
            os.makedirs(settings.EVIDENCE_STORAGE_PATH, exist_ok=True)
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

        resolved_path = await asyncio.to_thread(
            EvidenceService.resolve_accessible_path,
            ev.file_path,
            ev.file_name,
            ev.id,
            ev.hash_sha256,
        )
        if not resolved_path:
            return {
                "evidence_id": ev.id,
                "file_name": ev.file_name,
                "is_intact": False,
                "error": "Evidence file missing from storage repository.",
                "stored_hash": ev.hash_sha256,
                "disk_hash": None
            }

        disk_hash = EvidenceService.calculate_file_sha256(resolved_path)
        expected_hash = (ev.hash_sha256 or "").strip().lower()
        actual_hash = (disk_hash or "").strip().lower()
        is_intact = bool(expected_hash and actual_hash and actual_hash == expected_hash)

        return {
            "evidence_id": ev.id,
            "file_name": ev.file_name,
            "is_intact": is_intact,
            "stored_hash": ev.hash_sha256,
            "disk_hash": disk_hash,
            "verification_status": "VERIFIED_INTACT" if is_intact else "TAMPERED_OR_CORRUPT"
        }
