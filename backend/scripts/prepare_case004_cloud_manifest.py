"""
Case 004 Cloud Evidence Manifest Generator (Phase 7A).

Reads the verified local Case 004 manifest (source of truth) and produces a
cloud-ready ingestion manifest under gitignored backend/data/case004/case004_cloud_manifest.json.

Policy:
- Preserves Case 004 identity verbatim (never regenerates UUID).
- Marks authoritative supported artifacts (LNK, mIRC complete, PCAP, Registry hives/tx logs,
  IE index.dat, Outlook Express DBX, IE cookies, INI/URL/bookmarks) as upload-eligible.
- Includes SCHARDT.LOG acquisition provenance file when accessible locally.
- Excludes raw 4.54 GB disk image segments (SCHARDT.001–.008) from cloud upload.
- Excludes non-authoritative duplicate extraction copies (MIRC_LOGS) from upload while
  preserving duplicate/source references in metadata.
- Excludes Phase 6 deferred images/audio, trivial 58 B sndrec.wav, parsed caches, and reports.
- Keeps quarantined executables (4 PE binaries) and unsupported/mismatch items metadata-only.
- Assigns collision-free, case-scoped S3 object keys under
  cases/3cafbc82-f6b0-4979-a81f-1626a62ee076/{evidence|provenance}/...
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from app.parsers.dispatcher import CASE_003_NUMBER, CASE_003_UUID, CASE_004_NUMBER, CASE_004_UUID, CASE_PROFILE_WINDOWS_004
from app.parsers.windows.manager import WindowsArtifactParserManager
from app.services.evidence_service import EvidenceService

DEFAULT_MANIFEST_IN = Path(__file__).resolve().parent.parent / "data" / "case004" / "case004_manifest.json"
DEFAULT_CLOUD_MANIFEST_OUT = Path(__file__).resolve().parent.parent / "data" / "case004" / "case004_cloud_manifest.json"
DEFAULT_SCHARDT_LOG = Path.home() / "Downloads" / "SCHARDT_Dataset" / "SCHARDT.LOG"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _assert_case_004_identity(case_id: str, case_number: str, case_profile: str) -> None:
    if case_id.strip().lower() == CASE_003_UUID.lower() or case_number.strip().upper() == CASE_003_NUMBER.upper():
        raise ValueError("Refusing to target Case 003 inside Case 004 cloud manifest generator.")
    if case_id.strip().lower() != CASE_004_UUID.lower():
        raise ValueError(f"Unexpected Case 004 UUID '{case_id}' (expected '{CASE_004_UUID}').")
    if case_number.strip().upper() != CASE_004_NUMBER.upper():
        raise ValueError(f"Unexpected Case 004 number '{case_number}' (expected '{CASE_004_NUMBER}').")
    if case_profile.strip().upper() != CASE_PROFILE_WINDOWS_004:
        raise ValueError(f"Unexpected Case 004 profile '{case_profile}' (expected '{CASE_PROFILE_WINDOWS_004}').")


def _parser_map() -> Dict[str, Dict[str, str]]:
    caps = WindowsArtifactParserManager.get_capabilities()
    mapping: Dict[str, Dict[str, str]] = {}
    for key, info in caps.items():
        for at in info.get("artifact_types", []):
            mapping[at] = {
                "parser_key": key,
                "parser_name": str(info.get("parser", key)),
                "parser_version": str(info.get("version", "1.0.0")),
            }
    return mapping


def _classify_exclusion_reason(entry: Dict[str, Any], supported_types: set[str]) -> Optional[str]:
    is_auth = bool(entry.get("is_authoritative_working_copy", True))
    det = str(entry.get("detected_type") or "")
    proc = str(entry.get("processing_status") or "").upper()
    is_exec = bool(entry.get("is_executable", False))

    if is_exec or proc == "QUARANTINED_EXECUTABLE":
        return "QUARANTINED_EXECUTABLE_METADATA_ONLY"
    if not is_auth:
        return "NON_AUTHORITATIVE_DUPLICATE_EXTRACTION"
    if proc == "DEFERRED_PHASE6_MULTIMODAL" or det.startswith("IMAGE_") or det == "AUDIO_WAV":
        return "DEFERRED_MULTIMODAL_PHASE6"
    if proc == "TRIVIAL_TEMPLATE" or det == "AUDIO_WAV_TEMPLATE":
        return "TRIVIAL_AUDIO_TEMPLATE_EXCLUDED"
    if proc == "SIGNATURE_MISMATCH":
        return "SIGNATURE_MISMATCH_METADATA_ONLY"
    if proc == "MALFORMED":
        return "MALFORMED_ARTIFACT_METADATA_ONLY"
    if det not in supported_types:
        return "UNSUPPORTED_ARTIFACT_METADATA_ONLY"
    return None


def build_cloud_manifest(
    source_manifest: Dict[str, Any],
    *,
    schardt_log_path: Optional[Path] = None,
) -> Dict[str, Any]:
    case_meta = source_manifest.get("case_metadata") or {}
    case_id = str(case_meta.get("case_id") or "")
    case_number = str(case_meta.get("case_number") or "")
    case_profile = str(case_meta.get("case_profile") or "")
    _assert_case_004_identity(case_id, case_number, case_profile)

    pmap = _parser_map()
    supported_types = set(pmap.keys())
    acq_prov = source_manifest.get("acquisition_provenance") or {}
    mi = source_manifest.get("manifest_integrity") or {}
    manifest_fp = mi.get("manifest_fingerprint_sha256") or mi.get("fingerprint_sha256")

    upload_items: List[Dict[str, Any]] = []
    metadata_only_items: List[Dict[str, Any]] = []
    excluded_raw_segments: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    exclusion_counts: Counter[str] = Counter()
    upload_type_counts: Counter[str] = Counter()

    # 1. Include SCHARDT.LOG acquisition provenance file if available
    log_entry: Optional[Dict[str, Any]] = None
    if schardt_log_path and schardt_log_path.is_file():
        log_sha = _sha256_file(schardt_log_path)
        log_size = schardt_log_path.stat().st_size
        log_ev_id = str(uuid.uuid5(uuid.UUID(case_id), "ACQUISITION_PROVENANCE:SCHARDT.LOG"))
        log_obj_key = EvidenceService.build_case_scoped_object_key(
            case_id=case_id,
            file_id=log_ev_id,
            filename="SCHARDT.LOG",
            category="provenance",
        )
        if not EvidenceService.validate_object_key_ownership(log_obj_key, case_id):
            raise ValueError(f"Generated invalid provenance S3 key: {log_obj_key}")
        seen_keys.add(log_obj_key)
        log_entry = {
            "case_id": case_id,
            "evidence_id": log_ev_id,
            "file_name": "SCHARDT.LOG",
            "source_group": "ACQUISITION_PROVENANCE",
            "relative_path": "SCHARDT.LOG",
            "local_source_path": str(schardt_log_path),
            "artifact_classification": "ACQUISITION_LOG",
            "detected_type": "ACQUISITION_LOG",
            "file_size_bytes": log_size,
            "sha256": log_sha,
            "mime_type": "text/plain",
            "is_authoritative_working_copy": True,
            "is_duplicate_content": False,
            "is_independent_corroboration_source": True,
            "duplicate_references": [],
            "parser_support_status": "PROVENANCE_METADATA",
            "parser_name": None,
            "parser_version": None,
            "object_key": log_obj_key,
            "storage_tier": "S3_PROVENANCE",
            "upload_eligible": True,
            "exclusion_reason": None,
        }
        upload_items.append(log_entry)
        upload_type_counts["ACQUISITION_LOG"] += 1

    # 2. Exclude raw 4.54 GB disk image segments (metadata-only provenance retained)
    for seg in source_manifest.get("raw_disk_image_segments", []):
        excluded_raw_segments.append({
            "segment_name": seg.get("file_name") or seg.get("segment_name"),
            "size_bytes": int(seg.get("size_bytes") or 0),
            "sha256": seg.get("sha256"),
            "md5": seg.get("md5"),
            "md5_verification_status": seg.get("md5_verification_status"),
            "upload_eligible": False,
            "exclusion_reason": "RAW_DISK_IMAGE_SEGMENT_EXCLUDED_PER_PHASE7",
        })
        exclusion_counts["RAW_DISK_IMAGE_SEGMENT_EXCLUDED_PER_PHASE7"] += 1

    # 3. Build duplicate group lookup so preserved metadata keeps all sibling references
    dup_groups = (source_manifest.get("duplicate_content_report") or {}).get("groups", [])
    dup_refs_by_ev_id: Dict[str, List[str]] = {}
    for g in dup_groups:
        ev_ids = [str(m.get("evidence_id") or "") for m in g.get("members", []) if m.get("evidence_id")]
        for eid in ev_ids:
            dup_refs_by_ev_id[eid] = [other for other in ev_ids if other != eid]

    # 4. Classify extracted artifacts
    for entry in source_manifest.get("extracted_artifacts", []):
        ev_id = str(entry.get("evidence_id") or "")
        fname = str(entry.get("file_name") or "")
        rel_path = str(entry.get("relative_path") or fname)
        det = str(entry.get("detected_type") or "UNKNOWN")
        size_bytes = int(entry.get("size_bytes") or 0)
        sha256 = str(entry.get("sha256") or "")
        is_auth = bool(entry.get("is_authoritative_working_copy", True))
        is_dup = bool(entry.get("is_duplicate_content", False))
        is_ind = bool(entry.get("is_independent_corroboration_source", True))
        pinfo = pmap.get(det)

        reason = _classify_exclusion_reason(entry, supported_types)
        upload_eligible = reason is None

        obj_key: Optional[str] = None
        if upload_eligible:
            obj_key = EvidenceService.build_case_scoped_object_key(
                case_id=case_id,
                file_id=ev_id,
                filename=fname,
                category="evidence",
            )
            if not EvidenceService.validate_object_key_ownership(obj_key, case_id):
                raise ValueError(f"Generated invalid evidence S3 key: {obj_key}")
            if obj_key in seen_keys:
                raise ValueError(f"S3 object key collision detected: {obj_key}")
            seen_keys.add(obj_key)

        record = {
            "case_id": case_id,
            "evidence_id": ev_id,
            "file_name": fname,
            "source_group": str(entry.get("source_group") or "WINDOWS"),
            "relative_path": rel_path,
            "local_source_path": str(entry.get("source_path") or "") if upload_eligible else None,
            "artifact_classification": det,
            "detected_type": det,
            "file_size_bytes": size_bytes,
            "sha256": sha256,
            "mime_type": "application/octet-stream" if entry.get("is_binary", True) else "text/plain",
            "is_binary": bool(entry.get("is_binary", True)),
            "is_executable": bool(entry.get("is_executable", False)),
            "is_authoritative_working_copy": is_auth,
            "is_duplicate_content": is_dup,
            "is_independent_corroboration_source": is_ind,
            "canonical_corroboration_evidence_id": entry.get("canonical_corroboration_evidence_id"),
            "duplicate_references": dup_refs_by_ev_id.get(ev_id, []),
            "parser_support_status": "SUPPORTED" if pinfo else str(entry.get("processing_status") or "UNSUPPORTED"),
            "parser_name": pinfo["parser_name"] if pinfo else None,
            "parser_version": pinfo["parser_version"] if pinfo else None,
            "object_key": obj_key,
            "storage_tier": "S3_EVIDENCE" if upload_eligible else "METADATA_ONLY",
            "upload_eligible": upload_eligible,
            "exclusion_reason": reason,
            "warnings": list(entry.get("warnings") or []),
        }

        if upload_eligible:
            upload_items.append(record)
            upload_type_counts[det] += 1
        else:
            metadata_only_items.append(record)
            if reason:
                exclusion_counts[reason] += 1

    total_upload_bytes = sum(int(i["file_size_bytes"]) for i in upload_items)
    total_raw_bytes = sum(int(s["size_bytes"]) for s in excluded_raw_segments)

    cloud_manifest = {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_manifest_fingerprint_sha256": manifest_fp,
        "case_metadata": {
            "case_id": case_id,
            "case_number": case_number,
            "case_profile": case_profile,
            "title": case_meta.get("title") or "NIST CFReDS Hacking Case (SCHARDT) - Windows Forensic Investigation",
        },
        "s3_namespace_prefix": f"cases/{case_id}/",
        "s3_evidence_prefix": f"cases/{case_id}/evidence/",
        "s3_provenance_prefix": f"cases/{case_id}/provenance/",
        "acquisition_provenance": {
            "log_included_for_upload": log_entry is not None,
            "log_filename": acq_prov.get("log_filename"),
            "acquisition_tool": acq_prov.get("acquisition_tool"),
            "tool_version": acq_prov.get("tool_version"),
            "operating_mode": acq_prov.get("operating_mode"),
            "verify_mode": acq_prov.get("verify_mode"),
            "address_mode": acq_prov.get("address_mode"),
            "source_drive": acq_prov.get("source_drive"),
            "destination_drive": acq_prov.get("destination_drive"),
            "acquisition_notes": acq_prov.get("acquisition_notes", []),
        },
        "parser_versions": {
            k: {"parser": v["parser"], "version": v["version"]}
            for k, v in sorted(WindowsArtifactParserManager.get_capabilities().items())
        },
        "summary": {
            "proposed_upload_count": len(upload_items),
            "proposed_upload_bytes": total_upload_bytes,
            "proposed_upload_mb": round(total_upload_bytes / (1024 * 1024), 2),
            "upload_counts_by_type": dict(sorted(upload_type_counts.items())),
            "metadata_only_count": len(metadata_only_items),
            "excluded_raw_segments_count": len(excluded_raw_segments),
            "excluded_raw_segments_bytes": total_raw_bytes,
            "excluded_raw_segments_gb": round(total_raw_bytes / (1024 ** 3), 2),
            "exclusion_counts": dict(sorted(exclusion_counts.items())),
            "collision_free_object_keys": len(seen_keys) == len(upload_items),
        },
        "upload_items": upload_items,
        "metadata_only_items": metadata_only_items,
        "excluded_raw_disk_segments": excluded_raw_segments,
    }
    return cloud_manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare Case 004 Cloud Evidence Manifest (Phase 7A)")
    parser.add_argument("--manifest-in", type=Path, default=DEFAULT_MANIFEST_IN)
    parser.add_argument("--out", type=Path, default=DEFAULT_CLOUD_MANIFEST_OUT)
    parser.add_argument("--schardt-log", type=Path, default=DEFAULT_SCHARDT_LOG)
    parser.add_argument("--no-schardt-log", action="store_true")
    args = parser.parse_args()

    src = json.loads(args.manifest_in.read_text(encoding="utf-8"))
    log_path = None if args.no_schardt_log else args.schardt_log
    cloud_manifest = build_cloud_manifest(src, schardt_log_path=log_path)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(cloud_manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "CLOUD_MANIFEST_READY",
        "output_path": str(args.out),
        "case_id": cloud_manifest["case_metadata"]["case_id"],
        "case_profile": cloud_manifest["case_metadata"]["case_profile"],
        **cloud_manifest["summary"],
    }, indent=2))


if __name__ == "__main__":
    main()
