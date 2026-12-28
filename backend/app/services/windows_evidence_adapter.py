"""
Cloud & Local Windows Evidence Adapter & Case-Scoped Parsed Evidence Cache (Phase 5 / 7A).

Supports both:
- Local manifest-backed Windows artifacts (Phase 5 local validation)
- Cloud S3-backed Evidence records using case-scoped object keys (no absolute
  Windows paths required in deployed Linux/cloud environments)

Verifies SHA-256 before parsing, honors authoritative extraction priority
(MIRC_LOGS_COMPLETE over MIRC_LOGS), tracks duplicate corroboration flags,
assigns deterministic record IDs, and caches parsed output per
(case_id, evidence_id, sha256, parser_name, parser_version) so repeated agent
iterations never re-parse unchanged artifacts.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004, CaseAwareForensicDispatcher
from app.parsers.windows.manager import WindowsArtifactParserManager

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "case004" / "parsed_cache"


def deterministic_record_id(case_id: str, evidence_id: str, parser_name: str, record_index: int) -> str:
    raw = f"{case_id}|{evidence_id}|{parser_name}|{record_index}"
    return f"WREC-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16].upper()}"


def _cache_key(case_id: str, evidence_id: str, sha256: str, parser_name: str, parser_version: str) -> str:
    raw = f"{case_id}|{evidence_id}|{sha256}|{parser_name}|{parser_version}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class WindowsEvidenceAdapter:
    """Loads, verifies, caches, and parses local Windows case artifacts via CaseAwareForensicDispatcher."""

    def __init__(
        self,
        case_id: str,
        case_number: str,
        cache_dir: Optional[Path] = None,
        allowed_roots: Optional[List[str]] = None,
        use_cache: bool = True,
    ) -> None:
        self.case_id = case_id
        self.case_number = case_number
        self.cache_dir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        self.allowed_roots = allowed_roots
        self.use_cache = use_cache
        self.cache_hits = 0
        self.cache_misses = 0

    @staticmethod
    def load_manifest(manifest_path: Path) -> Dict[str, Any]:
        return json.loads(Path(manifest_path).read_text(encoding="utf-8"))

    def select_authoritative_items(
        self,
        manifest: Dict[str, Any],
        *,
        include_non_authoritative: bool = False,
        only_supported: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Returns manifest extracted artifact items respecting authoritative working-copy
        priority (e.g., MIRC_LOGS_COMPLETE preferred over MIRC_LOGS) and supported status.
        """
        caps = WindowsArtifactParserManager.get_capabilities()
        supported_types = {
            at
            for info in caps.values()
            for at in info.get("artifact_types", [])
        }
        items: List[Dict[str, Any]] = []
        for entry in manifest.get("extracted_artifacts", []):
            is_auth = entry.get("is_authoritative_working_copy", True)
            if not include_non_authoritative and not is_auth:
                continue
            det = entry.get("detected_type")
            if only_supported and det not in supported_types:
                continue
            items.append(entry)
        return items

    def _read_cache(self, key: str) -> Optional[Dict[str, Any]]:
        if not self.use_cache:
            return None
        path = self.cache_dir / self.case_id / f"{key}.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("cache_key") == key:
                self.cache_hits += 1
                return data["payload"]
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def _write_cache(self, key: str, payload: Dict[str, Any]) -> None:
        if not self.use_cache:
            return
        target_dir = self.cache_dir / self.case_id
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / f"{key}.json"
        path.write_text(
            json.dumps({"cache_key": key, "payload": payload}, separators=(",", ":")),
            encoding="utf-8",
        )

    def _resolve_storage_path(
        self,
        entry: Dict[str, Any],
        *,
        allow_s3: bool = True,
    ) -> tuple[Optional[str], Dict[str, Any]]:
        """
        Resolves either a local file path or a case-scoped S3 object key to a
        SHA-256-verified local file path (via EVIDENCE_CACHE_PATH for S3 objects).
        Never accepts cross-case S3 object keys or unsafe traversal paths.
        """
        from app.services.evidence_service import EvidenceService

        if EvidenceService.is_metadata_only_evidence(entry):
            return None, {"status": "METADATA_ONLY_NOT_UPLOADED", "resolved_path": None}

        ev_id = str(entry.get("evidence_id") or entry.get("id") or "")
        file_name = str(entry.get("file_name") or "")
        meta_dict = entry.get("extracted_metadata") if isinstance(entry.get("extracted_metadata"), dict) else {}
        expected_sha = str(entry.get("sha256") or entry.get("hash_sha256") or "")
        obj_key = str(entry.get("object_key") or meta_dict.get("object_key") or "").strip()
        src_path = str(entry.get("source_path") or entry.get("file_path") or "").strip()

        # Prefer explicit case-scoped S3 object key when src_path is an S3 key or unavailable locally
        candidate_key = obj_key if (obj_key and EvidenceService.is_s3_object_key(obj_key)) else (
            src_path if EvidenceService.is_s3_object_key(src_path) else ""
        )
        if candidate_key and allow_s3 and (not src_path or EvidenceService.is_s3_object_key(src_path) or not Path(src_path).is_file()):
            return EvidenceService.open_s3_binary_verified(
                {
                    "id": ev_id,
                    "case_id": self.case_id,
                    "file_name": file_name,
                    "object_key": candidate_key,
                    "file_path": candidate_key,
                    "hash_sha256": expected_sha or None,
                },
                case_id=self.case_id,
            )

        if not src_path:
            return None, {"status": "NO_PATH", "resolved_path": None}

        return EvidenceService.open_binary_artifact_verified(
            {
                "id": ev_id,
                "case_id": self.case_id,
                "file_name": file_name,
                "file_path": src_path,
                "hash_sha256": expected_sha or None,
            },
            allowed_roots=self.allowed_roots,
            allow_s3=allow_s3,
            case_id=self.case_id,
        )

    def parse_artifact_entry(
        self,
        entry: Dict[str, Any],
        *,
        max_records_per_file: Optional[int] = None,
        allow_s3: bool = True,
    ) -> Dict[str, Any]:
        """Parses one manifest or DB evidence entry with SHA-256 verification and version/hash-keyed caching."""
        meta_dict = entry.get("extracted_metadata") if isinstance(entry.get("extracted_metadata"), dict) else {}
        ev_id = str(entry.get("evidence_id") or entry.get("id") or "")
        src_path = str(entry.get("source_path") or entry.get("file_path") or meta_dict.get("object_key") or "")
        file_name = str(entry.get("file_name") or "")
        rel_path = str(entry.get("relative_path") or meta_dict.get("relative_path") or file_name)
        src_group = str(entry.get("source_group") or meta_dict.get("source_group") or "WINDOWS")
        expected_sha = str(entry.get("sha256") or entry.get("hash_sha256") or "")
        det_type = str(entry.get("detected_type") or meta_dict.get("detected_type") or entry.get("file_type") or "")
        is_dup = bool(entry.get("is_duplicate_content", meta_dict.get("is_duplicate_content", False)))
        is_ind = bool(entry.get("is_independent_corroboration_source", meta_dict.get("is_independent_corroboration_source", True)))

        caps = WindowsArtifactParserManager.get_capabilities()
        parser_info = next(
            (v for v in caps.values() if det_type in v.get("artifact_types", [])),
            {"parser": "WindowsDetector", "version": "1.0.0"},
        )
        ckey = _cache_key(
            self.case_id,
            ev_id,
            expected_sha,
            parser_info["parser"],
            parser_info["version"],
        )

        cached = self._read_cache(ckey)
        if cached is not None:
            return cached

        self.cache_misses += 1
        resolved_path, resolve_meta = self._resolve_storage_path(entry, allow_s3=allow_s3)
        if not resolved_path:
            status = resolve_meta.get("status", "MISSING")
            warn_msg = resolve_meta.get("error") or f"Evidence retrieval failed with status '{status}'."
            return {
                "evidence_id": ev_id,
                "file_name": file_name,
                "source_group": src_group,
                "relative_path": rel_path,
                "source_path": src_path,
                "expected_sha256": expected_sha,
                "artifact_type": det_type or "UNKNOWN",
                "status": status,
                "parser_key": None,
                "parser_name": parser_info["parser"],
                "parser_version": parser_info["version"],
                "is_duplicate_source": is_dup,
                "is_independent_corroboration_source": is_ind,
                "records": [],
                "conversations": [],
                "header": {},
                "summary": {"total_records": 0},
                "warnings": [warn_msg],
            }

        # When reading from verified S3 cache, allow the cache root during local parser dispatch
        from app.core.config import settings
        dispatch_roots = self.allowed_roots
        cache_root = str(Path(settings.EVIDENCE_CACHE_PATH).resolve())
        if dispatch_roots and str(Path(resolved_path).resolve()).startswith(cache_root):
            dispatch_roots = list(dispatch_roots) + [cache_root]

        result = CaseAwareForensicDispatcher.dispatch_local_file(
            resolved_path,
            case_profile=CASE_PROFILE_WINDOWS_004,
            case_id=self.case_id,
            case_number=self.case_number,
            evidence_id=ev_id,
            file_name=file_name,
            source_path=f"{src_group}:{rel_path}",
            expected_sha256=expected_sha or None,
            allowed_roots=dispatch_roots,
            is_duplicate_source=is_dup,
            is_independent_corroboration_source=is_ind,
        )

        # Assign deterministic record IDs and optional bounded cap
        records = result.get("records") or []
        if max_records_per_file is not None and len(records) > max_records_per_file:
            records = records[:max_records_per_file]
            result["warnings"] = list(result.get("warnings") or []) + [
                f"Adapter bounded records to {max_records_per_file}."
            ]
            if result.get("status") == "PARSED":
                result["status"] = "PARTIAL"

        for rec in records:
            rec["record_id"] = deterministic_record_id(
                self.case_id,
                ev_id,
                rec.get("parser_name", parser_info["parser"]),
                int(rec.get("record_index", 0)),
            )

        payload = {
            "evidence_id": ev_id,
            "file_name": file_name,
            "source_group": src_group,
            "relative_path": rel_path,
            "source_path": src_path,
            "expected_sha256": expected_sha,
            "artifact_type": result.get("artifact_type", det_type),
            "status": result.get("status", "UNKNOWN"),
            "parser_key": result.get("parser_key"),
            "parser_name": parser_info["parser"],
            "parser_version": parser_info["version"],
            "is_duplicate_source": is_dup,
            "is_independent_corroboration_source": is_ind,
            "records": records,
            "conversations": result.get("conversations", []),
            "header": result.get("header", {}),
            "summary": result.get("summary", {}),
            "warnings": result.get("warnings", []),
        }
        # Only cache deterministic successful/partial/empty/unsupported parses (not transient I/O errors)
        if result.get("status") in (
            "PARSED", "PARSED_WITH_WARNINGS", "PARTIAL", "EMPTY",
            "QUARANTINED_EXECUTABLE", "TRIVIAL_TEMPLATE", "SIGNATURE_MISMATCH",
            "DEFERRED_MULTIMODAL", "UNSUPPORTED", "MALFORMED",
        ):
            self._write_cache(ckey, payload)
        return payload

    def parse_evidence_records(
        self,
        evidence_records: List[Dict[str, Any]],
        *,
        include_non_authoritative: bool = False,
        only_supported: bool = True,
        allow_s3: bool = True,
        max_records_per_file: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Parses DB-backed Evidence dictionaries (with S3 object keys in file_path)
        without requiring any absolute Windows source paths.
        """
        caps = WindowsArtifactParserManager.get_capabilities()
        supported_types = {
            at
            for info in caps.values()
            for at in info.get("artifact_types", [])
        }
        selected: List[Dict[str, Any]] = []
        for rec in evidence_records:
            meta = rec.get("extracted_metadata") if isinstance(rec.get("extracted_metadata"), dict) else {}
            is_auth = meta.get("is_authoritative_working_copy", True)
            if not include_non_authoritative and not is_auth:
                continue
            upload_eligible = meta.get("upload_eligible", True)
            det = str(meta.get("detected_type") or rec.get("file_type") or "")
            if only_supported and (not upload_eligible or (det and det not in supported_types)):
                continue
            selected.append(rec)

        artifacts: List[Dict[str, Any]] = []
        status_counts: Dict[str, int] = {}
        type_counts: Dict[str, int] = {}
        record_counts_by_type: Dict[str, int] = {}
        errors: List[Dict[str, Any]] = []

        for entry in selected:
            parsed = self.parse_artifact_entry(
                entry,
                max_records_per_file=max_records_per_file,
                allow_s3=allow_s3,
            )
            artifacts.append(parsed)
            st = parsed["status"]
            at = parsed["artifact_type"]
            status_counts[st] = status_counts.get(st, 0) + 1
            type_counts[at] = type_counts.get(at, 0) + 1
            record_counts_by_type[at] = record_counts_by_type.get(at, 0) + len(parsed["records"])
            if st in (
                "HASH_MISMATCH", "MISSING", "MISSING_OR_UNSAFE", "CROSS_CASE_OR_UNSAFE_KEY",
                "READ_ERROR", "UNSAFE_PATH", "IDENTITY_MISMATCH", "CACHE_WRITE_ERROR",
            ):
                errors.append({
                    "evidence_id": parsed["evidence_id"],
                    "file_name": parsed["file_name"],
                    "status": st,
                    "warnings": parsed["warnings"],
                })

        total_records = sum(len(a["records"]) for a in artifacts)
        return {
            "case_id": self.case_id,
            "case_number": self.case_number,
            "case_profile": CASE_PROFILE_WINDOWS_004,
            "artifacts": artifacts,
            "summary": {
                "artifacts_selected": len(selected),
                "total_records": total_records,
                "status_counts": dict(sorted(status_counts.items())),
                "artifact_type_counts": dict(sorted(type_counts.items())),
                "record_counts_by_type": dict(sorted(record_counts_by_type.items())),
                "errors_count": len(errors),
                "cache_hits": self.cache_hits,
                "cache_misses": self.cache_misses,
            },
            "errors": errors,
        }

    def parse_manifest(
        self,
        manifest: Dict[str, Any],
        *,
        include_non_authoritative: bool = False,
        only_supported: bool = True,
        max_records_per_file: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Parses all selected manifest entries with bounded records and aggregate statistics."""
        entries = self.select_authoritative_items(
            manifest,
            include_non_authoritative=include_non_authoritative,
            only_supported=only_supported,
        )
        artifacts: List[Dict[str, Any]] = []
        status_counts: Dict[str, int] = {}
        type_counts: Dict[str, int] = {}
        record_counts_by_type: Dict[str, int] = {}
        errors: List[Dict[str, Any]] = []

        for entry in entries:
            parsed = self.parse_artifact_entry(entry, max_records_per_file=max_records_per_file)
            artifacts.append(parsed)
            st = parsed["status"]
            at = parsed["artifact_type"]
            status_counts[st] = status_counts.get(st, 0) + 1
            type_counts[at] = type_counts.get(at, 0) + 1
            record_counts_by_type[at] = record_counts_by_type.get(at, 0) + len(parsed["records"])
            if st in (
                "HASH_MISMATCH", "MISSING", "MISSING_OR_UNSAFE", "CROSS_CASE_OR_UNSAFE_KEY",
                "READ_ERROR", "UNSAFE_PATH", "IDENTITY_MISMATCH", "CACHE_WRITE_ERROR",
            ):
                errors.append({
                    "evidence_id": parsed["evidence_id"],
                    "file_name": parsed["file_name"],
                    "status": st,
                    "warnings": parsed["warnings"],
                })

        total_records = sum(len(a["records"]) for a in artifacts)
        return {
            "case_id": self.case_id,
            "case_number": self.case_number,
            "case_profile": CASE_PROFILE_WINDOWS_004,
            "artifacts": artifacts,
            "summary": {
                "artifacts_selected": len(entries),
                "total_records": total_records,
                "status_counts": dict(sorted(status_counts.items())),
                "artifact_type_counts": dict(sorted(type_counts.items())),
                "record_counts_by_type": dict(sorted(record_counts_by_type.items())),
                "errors_count": len(errors),
                "cache_hits": self.cache_hits,
                "cache_misses": self.cache_misses,
            },
            "errors": errors,
        }
