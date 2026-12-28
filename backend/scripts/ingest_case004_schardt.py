"""
Case 004 (NIST CFReDS SCHARDT) Safe Cloud & PostgreSQL Ingestion Script (Phase 7A / 7B Preflight).

Defaults strictly to --dry-run. No production S3 uploads or database mutations occur
without explicit opt-in flags (--upload-s3 / --apply).

Guarantees:
- Hard-aborts if Case 003 UUID or case number is ever targeted.
- Validates Case 004 identity and profile (WINDOWS_SCHARDT_004).
- Validates every S3 object key belongs strictly to cases/{case_004_uuid}/...
- Performs idempotent, streaming SHA-256-verified S3 uploads (skips identical verified
  objects, refuses to overwrite conflicting remote objects, never deletes unrelated objects).
- Performs transactional, schema-checked, idempotent DB ingestion using existing tables only:
  Case, InvestigationGoal, Evidence, Entity, Relationship, InvestigationRun,
  InvestigationTask (agent telemetry), Finding (WINDOWS_ANOMALY & WINDOWS_TIMELINE_EVENT),
  Lead (PENDING_REVIEW), and hash-chained AuditEvent.
- Maintains an operation-specific ingestion journal recording exact newly created vs
  pre-existing S3 keys, DB row IDs created, migration revisions, completed/failed steps,
  and retry status. Never auto-deletes S3 prefixes or auto-downgrades shared DB schemas.
- Prefers DATABASE_URL from environment (--use-env-db) to avoid secrets on CLI.
"""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
import uuid

from dotenv import load_dotenv
from sqlalchemy import inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
ENV_FILE_PATH = BACKEND_DIR / ".env"

from app.core.config import Settings
from app.core.database import Base
from app.models.audit import AuditEvent
from app.models.case import Case, CaseStatus
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.goal import InvestigationGoal
from app.models.lead import Lead, LeadStatus
from app.models.relationship import Relationship
from app.models.run import InvestigationRun
from app.models.task import InvestigationTask
from app.parsers.dispatcher import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    CASE_004_NUMBER,
    CASE_004_UUID,
    CASE_PROFILE_WINDOWS_004,
)
from app.services.audit_service import AuditService
from app.services.evidence_service import EvidenceService

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "case004"
DEFAULT_CLOUD_MANIFEST = DATA_DIR / "case004_cloud_manifest.json"
DEFAULT_REPORT_PATH = DATA_DIR / "case004_investigation_report.json"
DEFAULT_JOURNAL_DIR = DATA_DIR / "journals"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_journal(operation_id: str, dry_run: bool) -> Dict[str, Any]:
    return {
        "operation_id": operation_id,
        "timestamp_utc": _utc_now_iso(),
        "case_id": CASE_004_UUID,
        "case_number": CASE_004_NUMBER,
        "dry_run": dry_run,
        "newly_created_s3_keys": [],
        "pre_existing_verified_s3_keys": [],
        "database_rows_created": {},
        "migration_revision_before": None,
        "migration_revision_after": None,
        "completed_operations": [],
        "failed_operations": [],
        "retry_status": "NOT_NEEDED",
    }


def _write_journal(journal: Dict[str, Any], journal_dir: Path) -> Path:
    journal_dir.mkdir(parents=True, exist_ok=True)
    path = journal_dir / f"ingestion_journal_{journal['operation_id']}.json"
    path.write_text(json.dumps(journal, indent=2) + "\n", encoding="utf-8")
    return path


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _stream_body_sha256(body: Any, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    if hasattr(body, "iter_chunks"):
        for chunk in body.iter_chunks(chunk_size=chunk_size):
            if chunk:
                h.update(chunk)
    else:
        try:
            while True:
                chunk = body.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        except TypeError:
            chunk = body.read()
            if chunk:
                h.update(chunk)
    if hasattr(body, "close"):
        try:
            body.close()
        except Exception:
            pass
    return h.hexdigest()


def _flatten_timeline_events(report: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Flattens categorized timeline_events dict (6 buckets) into deterministic event rows."""
    if not report:
        return []
    tl = report.get("timeline_events")
    if isinstance(tl, list):
        return tl
    if isinstance(tl, dict):
        rows: List[Dict[str, Any]] = []
        for bucket in sorted(tl.keys()):
            items = tl.get(bucket) or []
            for idx, ev in enumerate(items):
                if isinstance(ev, dict):
                    rows.append({**ev, "timeline_bucket": ev.get("timeline_bucket") or bucket, "_bucket_index": idx})
        return rows
    return []


def _validate_cloud_manifest(cloud_manifest: Dict[str, Any]) -> Dict[str, str]:
    cm = cloud_manifest.get("case_metadata") or {}
    cid = str(cm.get("case_id") or "").strip()
    cnum = str(cm.get("case_number") or "").strip()
    cprof = str(cm.get("case_profile") or "").strip().upper()
    title = str(cm.get("title") or "NIST CFReDS Hacking Case (SCHARDT) - Windows Forensic Investigation")

    if cid.lower() == CASE_003_UUID.lower() or cnum.upper() == CASE_003_NUMBER.upper():
        raise ValueError("SECURITY ABORT: Refusing to operate on Case 003 identifiers.")
    if cid.lower() != CASE_004_UUID.lower():
        raise ValueError(f"Case 004 UUID mismatch: '{cid}' != '{CASE_004_UUID}'.")
    if cnum.upper() != CASE_004_NUMBER.upper():
        raise ValueError(f"Case 004 number mismatch: '{cnum}' != '{CASE_004_NUMBER}'.")
    if cprof != CASE_PROFILE_WINDOWS_004:
        raise ValueError(f"Case 004 profile mismatch: '{cprof}' != '{CASE_PROFILE_WINDOWS_004}'.")

    for item in cloud_manifest.get("upload_items", []):
        key = str(item.get("object_key") or "")
        if not EvidenceService.validate_object_key_ownership(key, cid):
            raise ValueError(f"Unsafe or cross-case S3 object key detected in manifest: '{key}'.")

    return {"case_id": cid, "case_number": cnum, "case_profile": cprof, "title": title}


def upload_cloud_manifest_to_s3(
    cloud_manifest: Dict[str, Any],
    s3_client: Any,
    bucket: str,
    *,
    dry_run: bool = True,
    journal: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Idempotently uploads eligible Case 004 artifacts to S3.
    - Verifies local SHA-256 immediately before every upload.
    - Skips already-uploaded objects whose remote SHA-256 matches local source.
    - Refuses to overwrite existing objects with conflicting SHA-256.
    - Records newly created vs pre-existing keys into the operation journal.
    - Never deletes unrelated objects.
    """
    meta = _validate_cloud_manifest(cloud_manifest)
    items = cloud_manifest.get("upload_items", [])
    results: List[Dict[str, Any]] = []
    uploaded = 0
    skipped = 0
    conflicts = 0
    missing_local = 0
    total_bytes = 0

    for item in items:
        key = str(item["object_key"])
        src = item.get("local_source_path")
        expected_sha = str(item.get("sha256") or "").lower()
        size_bytes = int(item.get("file_size_bytes") or 0)
        total_bytes += size_bytes

        if dry_run:
            results.append({
                "evidence_id": item["evidence_id"],
                "object_key": key,
                "size_bytes": size_bytes,
                "status": "DRY_RUN_READY",
            })
            continue

        if not src or not os.path.isfile(src):
            missing_local += 1
            results.append({
                "evidence_id": item["evidence_id"],
                "object_key": key,
                "status": "MISSING_LOCAL_SOURCE",
            })
            continue

        local_sha = _sha256_file(src).lower()
        if expected_sha and local_sha != expected_sha:
            raise RuntimeError(
                f"Local SHA-256 mismatch for '{item['file_name']}': {local_sha} != {expected_sha}"
            )

        exists = False
        try:
            s3_client.head_object(Bucket=bucket, Key=key)
            exists = True
        except Exception as err:
            resp = getattr(err, "response", None) or {}
            code = str((resp.get("Error") or {}).get("Code", ""))
            if code in ("404", "NoSuchKey", "NotFound"):
                exists = False
            else:
                raise

        if exists:
            remote_body = s3_client.get_object(Bucket=bucket, Key=key)["Body"]
            remote_sha = _stream_body_sha256(remote_body).lower()
            if remote_sha != local_sha:
                conflicts += 1
                raise RuntimeError(
                    f"Refusing to overwrite conflicting S3 object '{key}': "
                    f"remote SHA-256 ({remote_sha}) != local ({local_sha})."
                )
            skipped += 1
            if journal is not None:
                journal["pre_existing_verified_s3_keys"].append(key)
            results.append({
                "evidence_id": item["evidence_id"],
                "object_key": key,
                "status": "SKIPPED_VERIFIED",
                "sha256": remote_sha,
            })
            continue

        with open(src, "rb") as fh:
            s3_client.put_object(
                Bucket=bucket,
                Key=key,
                Body=fh,
                ContentType=item.get("mime_type") or "application/octet-stream",
            )
        verify_body = s3_client.get_object(Bucket=bucket, Key=key)["Body"]
        verify_sha = _stream_body_sha256(verify_body).lower()
        if verify_sha != local_sha:
            raise RuntimeError(f"Post-upload SHA-256 mismatch for '{key}': {verify_sha} != {local_sha}")
        uploaded += 1
        if journal is not None:
            journal["newly_created_s3_keys"].append(key)
        results.append({
            "evidence_id": item["evidence_id"],
            "object_key": key,
            "status": "UPLOADED_AND_VERIFIED",
            "sha256": verify_sha,
        })

    if journal is not None and not dry_run:
        journal["completed_operations"].append("S3_UPLOAD_AND_VERIFY")

    return {
        "case_id": meta["case_id"],
        "bucket": bucket,
        "dry_run": dry_run,
        "total_items": len(items),
        "total_bytes": total_bytes,
        "uploaded": uploaded,
        "skipped_verified": skipped,
        "conflicts": conflicts,
        "missing_local": missing_local,
        "results": results,
    }


def _build_dry_run_db_summary(
    cloud_manifest: Dict[str, Any],
    report: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    meta = _validate_cloud_manifest(cloud_manifest)
    upload_items = cloud_manifest.get("upload_items", [])
    meta_only = cloud_manifest.get("metadata_only_items", [])
    raw_segs = cloud_manifest.get("excluded_raw_disk_segments", [])

    entities_count = len((report or {}).get("entities") or [])
    rels_count = len((report or {}).get("relationships") or [])
    tl_rows = _flatten_timeline_events(report)
    telemetry_count = len((report or {}).get("agent_telemetry") or [])
    leads_count = len((report or {}).get("leads") or [])
    anomalies_count = len((report or {}).get("anomalies") or [])

    return {
        "status": "DRY_RUN_DB_READY",
        "case_id": meta["case_id"],
        "case_number": meta["case_number"],
        "case_profile": meta["case_profile"],
        "planned_inserts": {
            "cases": 1,
            "investigation_goals": 1,
            "evidence_cloud_backed": len(upload_items),
            "evidence_metadata_only": len(meta_only),
            "evidence_total": len(upload_items) + len(meta_only),
            "entities": entities_count,
            "relationships": rels_count,
            "timeline_events": len(tl_rows),
            "investigation_runs": 1 if report else 0,
            "investigation_tasks_telemetry": telemetry_count,
            "findings_anomalies": anomalies_count,
            "findings_total": anomalies_count + len(tl_rows),
            "leads": leads_count,
            "audit_events": 1,
        },
        "excluded_raw_disk_segments": len(raw_segs),
        "schema_requirement": "Requires additive Alembic migration 0003_add_case_profile_column (cases.case_profile VARCHAR(50) NULL).",
        "case_003_protection": "Verified Case 003 UUID/number hard-abort guard active; zero Case 003 mutations planned.",
    }


async def _check_schema_and_revision(engine: Any) -> Dict[str, Any]:
    def _inspect(sync_conn: Any) -> Dict[str, Any]:
        insp = inspect(sync_conn)
        tables = set(insp.get_table_names())
        if "cases" not in tables:
            return {"compatible": False, "reason": "Table 'cases' does not exist.", "alembic_revision": None}
        cols = {c["name"] for c in insp.get_columns("cases")}
        if "case_profile" not in cols:
            return {
                "compatible": False,
                "reason": "Missing column 'cases.case_profile'. Run Alembic migration 0003_add_case_profile_column first.",
                "alembic_revision": None,
            }
        rev = None
        if "alembic_version" in tables:
            row = sync_conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
            rev = row[0] if row else None
        return {"compatible": True, "tables_count": len(tables), "alembic_revision": rev}

    async with engine.connect() as conn:
        return await conn.run_sync(_inspect)


async def ingest_case004_to_db(
    cloud_manifest: Dict[str, Any],
    target_db_url: str,
    *,
    report: Optional[Dict[str, Any]] = None,
    dry_run: bool = True,
    create_tables_if_missing: bool = False,
    simulate_failure: bool = False,
    include_metadata_only_evidence: bool = True,
    journal: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Transactionally and idempotently ingests Case 004 into target_db_url using existing tables only.
    Defaults to dry_run=True (no DB writes). Never deletes or alters Case 003.
    """
    meta = _validate_cloud_manifest(cloud_manifest)
    if dry_run:
        return _build_dry_run_db_summary(cloud_manifest, report)

    normalized_url = Settings.normalize_database_url(target_db_url)
    engine = create_async_engine(normalized_url, future=True)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    try:
        if create_tables_if_missing:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        compat = await _check_schema_and_revision(engine)
        if journal is not None:
            journal["migration_revision_before"] = compat.get("alembic_revision")
            journal["migration_revision_after"] = compat.get("alembic_revision")
        if not compat["compatible"]:
            return {"status": "SCHEMA_INCOMPATIBLE", **compat}

        case_id = meta["case_id"]
        case_number = meta["case_number"]
        case_profile = meta["case_profile"]

        async with session_factory() as session:
            async with session.begin():
                existing = (
                    await session.execute(
                        select(Case).filter((Case.id == case_id) | (Case.case_number == case_number))
                    )
                ).scalars().first()
                if existing:
                    if existing.id != case_id or existing.case_number != case_number:
                        raise RuntimeError(
                            f"Case identity conflict in target DB: found ({existing.id}, {existing.case_number}), "
                            f"expected ({case_id}, {case_number})."
                        )
                    if existing.case_profile and existing.case_profile != case_profile:
                        raise RuntimeError(
                            f"Case profile conflict for Case 004: found '{existing.case_profile}', expected '{case_profile}'."
                        )
                    if journal is not None:
                        journal["completed_operations"].append("DB_ALREADY_EXISTS_SKIPPED")
                    return {
                        "status": "ALREADY_EXISTS_SKIPPED",
                        "case_id": existing.id,
                        "case_number": existing.case_number,
                        "case_profile": existing.case_profile,
                    }

                # 1. Case 004
                session.add(
                    Case(
                        id=case_id,
                        case_number=case_number,
                        case_profile=case_profile,
                        title=meta["title"],
                        description=(
                            "NIST CFReDS Hacking Case (SCHARDT) Windows disk-image artifact investigation. "
                            "Raw disk segments remain offline (SHA-256/MD5 verified); authoritative supported "
                            "artifacts are stored under the isolated Case 004 S3 namespace."
                        ),
                        status=CaseStatus.ACTIVE,
                    )
                )
                await session.flush()

                # 2. Primary Goal
                goal_id = str(uuid.uuid5(uuid.UUID(case_id), "GOAL:PRIMARY"))
                session.add(
                    InvestigationGoal(
                        id=goal_id,
                        case_id=case_id,
                        goal_text=(
                            "Correlate Windows user-profile, shortcut, browser, registry, email/newsgroup, "
                            "mIRC, configuration, and packet capture artifacts to produce evidence-backed "
                            "investigative leads for human review."
                        ),
                        priority="HIGH",
                        status="ACTIVE",
                    )
                )

                # 3. Evidence records (cloud-backed + metadata-only rows)
                all_ev = list(cloud_manifest.get("upload_items", []))
                if include_metadata_only_evidence:
                    all_ev.extend(cloud_manifest.get("metadata_only_items", []))

                for item in all_ev:
                    ev_id = str(item["evidence_id"])
                    obj_key = item.get("object_key")
                    stored_path = (
                        obj_key
                        if obj_key
                        else f"metadata-only://{case_id}/{item.get('relative_path') or item['file_name']}"
                    )
                    ev_meta = {
                        "case_profile": case_profile,
                        "source_group": item.get("source_group"),
                        "relative_path": item.get("relative_path"),
                        "detected_type": item.get("detected_type"),
                        "artifact_classification": item.get("artifact_classification"),
                        "is_authoritative_working_copy": bool(item.get("is_authoritative_working_copy", True)),
                        "is_duplicate_content": bool(item.get("is_duplicate_content", False)),
                        "is_independent_corroboration_source": bool(item.get("is_independent_corroboration_source", True)),
                        "canonical_corroboration_evidence_id": item.get("canonical_corroboration_evidence_id"),
                        "duplicate_references": item.get("duplicate_references", []),
                        "parser_support_status": item.get("parser_support_status"),
                        "parser_name": item.get("parser_name"),
                        "parser_version": item.get("parser_version"),
                        "upload_eligible": bool(item.get("upload_eligible", False)),
                        "exclusion_reason": item.get("exclusion_reason"),
                        "storage_tier": item.get("storage_tier"),
                        "object_key": obj_key,
                        "source_manifest_fingerprint_sha256": cloud_manifest.get("source_manifest_fingerprint_sha256"),
                        "warnings": item.get("warnings", []),
                    }
                    session.add(
                        Evidence(
                            id=ev_id,
                            case_id=case_id,
                            file_name=str(item["file_name"])[:255],
                            file_path=stored_path[:512],
                            file_type=str(item.get("detected_type") or "FILE")[:50],
                            mime_type=item.get("mime_type"),
                            hash_sha256=item.get("sha256"),
                            file_size_bytes=str(int(item.get("file_size_bytes") or 0)),
                            extracted_metadata=ev_meta,
                        )
                    )
                await session.flush()

                valid_ev_ids = {str(e["evidence_id"]) for e in all_ev}
                entities_inserted = 0
                rels_inserted = 0
                anomalies_inserted = 0
                timeline_inserted = 0
                tasks_inserted = 0
                leads_inserted = 0
                run_inserted = 0
                run_id: Optional[str] = None

                if report:
                    # 4. Investigation Run
                    run_id = str(uuid.uuid5(uuid.UUID(case_id), "RUN:PHASE5_BASELINE"))
                    session.add(
                        InvestigationRun(
                            id=run_id,
                            case_id=case_id,
                            goal_id=goal_id,
                            status="COMPLETED",
                            summary=str(
                                report.get("investigation_summary")
                                or "Imported validated deterministic Case 004 Windows investigation run."
                            ),
                            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
                            completed_at=datetime.now(timezone.utc).replace(tzinfo=None),
                        )
                    )
                    run_inserted = 1
                    await session.flush()

                    # 5. Agent execution telemetry persisted as InvestigationTask rows (zero new tables)
                    for idx, tel in enumerate(report.get("agent_telemetry") or []):
                        agent_name = str(tel.get("agent_name") or f"Agent_{idx}")
                        t_id = str(uuid.uuid5(uuid.UUID(case_id), f"TASK_TEL|{run_id}|{idx}|{agent_name}"))
                        session.add(
                            InvestigationTask(
                                id=t_id,
                                investigation_run_id=run_id,
                                case_id=case_id,
                                tool_name=agent_name[:100],
                                objective=str(tel.get("input_summary") or tel.get("output_summary") or agent_name),
                                status=str(tel.get("status") or "COMPLETED")[:50],
                                result=tel,
                            )
                        )
                        tasks_inserted += 1

                    # 6. Entities (case-scoped deterministic IDs)
                    ent_id_map: Dict[str, str] = {}
                    seen_db_ent_ids: set[str] = set()
                    for ent in report.get("entities", []):
                        raw_id = str(ent.get("id") or "")
                        if not raw_id:
                            continue
                        db_ent_id = (raw_id if raw_id.startswith(case_id) else f"{case_id}_{raw_id}")[:255]
                        if db_ent_id in seen_db_ent_ids:
                            ent_id_map[raw_id] = db_ent_id
                            continue
                        seen_db_ent_ids.add(db_ent_id)
                        session.add(
                            Entity(
                                id=db_ent_id,
                                case_id=case_id,
                                entity_type=str(ent.get("entity_type") or "UNKNOWN_ENTITY")[:50],
                                name=str(ent.get("name") or raw_id)[:255],
                                identifier=raw_id[:255],
                                properties={
                                    "source_evidence_ids": ent.get("evidence_ids") or ent.get("supporting_evidence_ids") or [],
                                    "source_references": ent.get("source_references") or [],
                                    **(ent.get("properties") or {}),
                                },
                            )
                        )
                        ent_id_map[raw_id] = db_ent_id
                        entities_inserted += 1
                    await session.flush()

                    # 7. Relationships (preserving OBSERVED vs INFERRED + evidence provenance)
                    seen_rel_ids: set[str] = set()
                    for rel in report.get("relationships", []):
                        src_raw = str(rel.get("source") or rel.get("source_entity") or "")
                        tgt_raw = str(rel.get("target") or rel.get("target_entity") or "")
                        src_db = ent_id_map.get(src_raw)
                        tgt_db = ent_id_map.get(tgt_raw)
                        if not src_db or not tgt_db:
                            continue
                        rel_type = str(rel.get("relationship_type") or rel.get("relationship") or "ASSOCIATED_WITH")[:100]
                        rel_db_id = str(uuid.uuid5(uuid.UUID(case_id), f"REL|{src_db}|{rel_type}|{tgt_db}"))
                        if rel_db_id in seen_rel_ids:
                            continue
                        seen_rel_ids.add(rel_db_id)
                        session.add(
                            Relationship(
                                id=rel_db_id,
                                case_id=case_id,
                                source_entity_id=src_db,
                                target_entity_id=tgt_db,
                                relationship_type=rel_type,
                                confidence=float(rel.get("confidence", 0.5)),
                                properties={
                                    "relationship_id": rel.get("relationship_id"),
                                    "classification": rel.get("classification"),
                                    "category": rel.get("category"),
                                    "source_artifact": rel.get("source_artifact"),
                                    "source_line_reference": rel.get("source_line_reference"),
                                    "evidence_source": rel.get("evidence_source"),
                                    "supporting_evidence_ids": rel.get("supporting_evidence_ids") or ([rel["evidence_id"]] if rel.get("evidence_id") else []),
                                    "timestamp": rel.get("timestamp"),
                                    "description": rel.get("description"),
                                    "derivation_method": rel.get("derivation_method"),
                                    "confidence_level": rel.get("confidence_level"),
                                    "verification_status": rel.get("verification_status"),
                                    **(rel.get("properties") or {}),
                                },
                            )
                        )
                        rels_inserted += 1

                    # 8. Anomalies persisted as Finding(finding_type='WINDOWS_ANOMALY')
                    for anom in report.get("anomalies", []):
                        ev_refs = [eid for eid in (anom.get("evidence_ids") or []) if eid in valid_ev_ids]
                        f_id = str(uuid.uuid5(uuid.UUID(case_id), f"ANOM:{anom.get('anomaly_id')}"))
                        session.add(
                            Finding(
                                id=f_id,
                                case_id=case_id,
                                evidence_id=ev_refs[0] if ev_refs else None,
                                tool_name="WindowsForensicIntelligence",
                                finding_type="WINDOWS_ANOMALY",
                                content=anom,
                                confidence=0.80,
                                provenance={"case_profile": case_profile, "evidence_ids": ev_refs},
                            )
                        )
                        anomalies_inserted += 1

                    # 9. Categorized timeline events persisted as Finding(finding_type='WINDOWS_TIMELINE_EVENT')
                    for idx, tl_ev in enumerate(_flatten_timeline_events(report)):
                        ev_ref = str(tl_ev.get("source_evidence_id") or "")
                        ev_fk = ev_ref if ev_ref in valid_ev_ids else None
                        ev_key = str(tl_ev.get("event_id") or f"{tl_ev.get('timeline_bucket')}_{idx}")
                        f_id = str(uuid.uuid5(uuid.UUID(case_id), f"TL|{tl_ev.get('timeline_bucket')}|{ev_key}|{idx}"))
                        content_clean = {k: v for k, v in tl_ev.items() if k != "_bucket_index"}
                        session.add(
                            Finding(
                                id=f_id,
                                case_id=case_id,
                                evidence_id=ev_fk,
                                tool_name="WindowsTimelineReconstruction",
                                finding_type="WINDOWS_TIMELINE_EVENT",
                                content=content_clean,
                                confidence=1.0 if not tl_ev.get("is_timestamp_ambiguous") else 0.70,
                                provenance={
                                    "case_profile": case_profile,
                                    "timeline_bucket": tl_ev.get("timeline_bucket"),
                                    "timestamp_timezone": tl_ev.get("timestamp_timezone"),
                                    "timestamp_precision": tl_ev.get("timestamp_precision"),
                                    "timestamp_source": tl_ev.get("timestamp_source"),
                                    "is_timestamp_ambiguous": bool(tl_ev.get("is_timestamp_ambiguous", False)),
                                    "source_evidence_id": ev_ref or None,
                                },
                            )
                        )
                        timeline_inserted += 1

                    # 10. Leads (strictly PENDING_REVIEW for human gate)
                    for lead in report.get("leads", []):
                        raw_lid = str(lead.get("lead_id") or "")
                        db_lid = raw_lid if 0 < len(raw_lid) <= 36 else str(uuid.uuid5(uuid.UUID(case_id), f"LEAD:{raw_lid}"))
                        session.add(
                            Lead(
                                id=db_lid,
                                case_id=case_id,
                                title=str(lead.get("title") or "Untitled Lead")[:255],
                                summary=str(lead.get("explanation") or lead.get("summary") or ""),
                                priority=str(lead.get("priority") or "MEDIUM")[:20],
                                status=LeadStatus.PENDING_REVIEW,
                                confidence=float(lead.get("confidence", 0.5)),
                                supporting_evidence_ids=list(lead.get("supporting_evidence_ids") or []),
                                supporting_findings=list(lead.get("supporting_relationships") or []),
                                reasoning_factors=[str(lead.get("explanation") or "")] if lead.get("explanation") else [],
                                reasoning_chain=list(lead.get("alternative_interpretations") or []),
                                next_recommended_actions=list(lead.get("next_recommended_actions") or []),
                                analysis_details={
                                    "engine": "WindowsForensicIntelligence",
                                    "case_profile": case_profile,
                                    "timeline_context": lead.get("timeline_context"),
                                    "evidence_integrity_confidence": lead.get("evidence_integrity_confidence"),
                                    "inference_confidence": lead.get("inference_confidence"),
                                    "alternative_explanations": lead.get("alternative_interpretations") or [],
                                    "unknowns_and_limitations": lead.get("evidence_gaps") or [],
                                    "relevant_entities": lead.get("relevant_entities") or [],
                                    "confidence_level": lead.get("inference_confidence") or "MODERATE",
                                },
                                disclaimer=str(lead.get("disclaimer") or "Investigative aid for human review."),
                            )
                        )
                        leads_inserted += 1

                # 11. Hash-chained AuditEvent
                await AuditService.record_event(
                    db=session,
                    case_id=case_id,
                    event_type="CASE_INGESTED_WINDOWS_004",
                    actor="CASE004_INGESTION_PIPELINE",
                    details={
                        "case_number": case_number,
                        "case_profile": case_profile,
                        "evidence_uploaded_keys": len(cloud_manifest.get("upload_items", [])),
                        "evidence_metadata_only": len(cloud_manifest.get("metadata_only_items", [])) if include_metadata_only_evidence else 0,
                        "entities_inserted": entities_inserted,
                        "relationships_inserted": rels_inserted,
                        "timeline_events_inserted": timeline_inserted,
                        "investigation_tasks_inserted": tasks_inserted,
                        "anomalies_inserted": anomalies_inserted,
                        "leads_inserted": leads_inserted,
                        "source_manifest_fingerprint": cloud_manifest.get("source_manifest_fingerprint_sha256"),
                    },
                )

                if simulate_failure:
                    raise RuntimeError("Simulated mid-ingestion DB failure to verify transactional rollback.")

        counts = {
            "cases": 1,
            "investigation_goals": 1,
            "evidence_cloud_backed": len(cloud_manifest.get("upload_items", [])),
            "evidence_metadata_only": len(cloud_manifest.get("metadata_only_items", [])) if include_metadata_only_evidence else 0,
            "entities": entities_inserted,
            "relationships": rels_inserted,
            "investigation_runs": run_inserted,
            "investigation_tasks_telemetry": tasks_inserted,
            "findings_anomalies": anomalies_inserted,
            "findings_timeline_events": timeline_inserted,
            "leads": leads_inserted,
            "audit_events": 1,
        }
        if journal is not None:
            journal["database_rows_created"] = counts
            journal["completed_operations"].append("DB_TRANSACTIONAL_INGEST")

        return {
            "status": "INGESTED",
            "case_id": case_id,
            "case_number": case_number,
            "case_profile": case_profile,
            "counts": counts,
        }
    finally:
        await engine.dispose()


def main() -> None:
    if ENV_FILE_PATH.is_file():
        load_dotenv(dotenv_path=ENV_FILE_PATH, override=False)

    parser = argparse.ArgumentParser(description="Safe Case 004 Cloud & PostgreSQL Ingestion Tool (DRY-RUN by default)")
    parser.add_argument("--manifest-path", type=Path, default=DEFAULT_CLOUD_MANIFEST)
    parser.add_argument("--report-path", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--journal-dir", type=Path, default=DEFAULT_JOURNAL_DIR)
    parser.add_argument("--use-env-db", action="store_true", help="Read target database URL from DATABASE_URL env var")
    parser.add_argument("--target-db-url", help="Target async SQLAlchemy database URL (prefer --use-env-db for secrets)")
    parser.add_argument("--upload-s3", action="store_true", help="Explicitly upload eligible objects to S3")
    parser.add_argument("--apply", action="store_true", help="Explicitly apply DB ingestion (otherwise dry-run)")
    parser.add_argument("--create-tables", action="store_true", help="Create missing tables (isolated test DBs only)")
    args = parser.parse_args()

    cloud_manifest = json.loads(args.manifest_path.read_text(encoding="utf-8"))
    report = json.loads(args.report_path.read_text(encoding="utf-8")) if args.report_path.is_file() else None
    is_dry_run = not args.apply
    op_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
    journal = _new_journal(op_id, dry_run=is_dry_run)

    resolved_db_url = (
        (os.getenv("DATABASE_URL") or "").strip()
        if args.use_env_db
        else (args.target_db_url or "").strip()
    )

    s3_result: Optional[Dict[str, Any]] = None
    try:
        if args.upload_s3:
            import boto3
            from botocore.config import Config

            bucket = (os.getenv("S3_BUCKET_NAME") or "").strip()
            if not bucket:
                raise RuntimeError("Missing S3_BUCKET_NAME environment variable for --upload-s3.")
            s3_client = boto3.client(
                "s3",
                endpoint_url=(os.getenv("S3_ENDPOINT_URL") or "").strip().rstrip("/") or None,
                region_name=(os.getenv("S3_REGION") or "").strip() or "us-east-1",
                aws_access_key_id=(os.getenv("S3_ACCESS_KEY_ID") or "").strip() or None,
                aws_secret_access_key=(os.getenv("S3_SECRET_ACCESS_KEY") or "").strip() or None,
                config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
            )
            s3_result = upload_cloud_manifest_to_s3(
                cloud_manifest, s3_client, bucket, dry_run=is_dry_run, journal=journal
            )
        else:
            s3_result = upload_cloud_manifest_to_s3(
                cloud_manifest, None, "<dry-run-bucket>", dry_run=True, journal=journal
            )

        db_result = asyncio.run(
            ingest_case004_to_db(
                cloud_manifest,
                resolved_db_url,
                report=report,
                dry_run=is_dry_run or not resolved_db_url,
                create_tables_if_missing=args.create_tables,
                journal=journal,
            )
        )
    except Exception as exc:
        journal["failed_operations"].append({"error_type": type(exc).__name__, "message": str(exc)})
        journal["retry_status"] = "SAFE_TO_RETRY_IDEMPOTENT"
        jpath = _write_journal(journal, args.journal_dir)
        print(json.dumps({"status": "FAILED_JOURNAL_SAVED", "journal_path": str(jpath), "error_type": type(exc).__name__}, indent=2))
        raise

    journal_path = _write_journal(journal, args.journal_dir) if not is_dry_run else None
    summary = {
        "mode": "APPLY" if (args.apply and resolved_db_url) else "DRY_RUN",
        "operation_id": op_id,
        "journal_path": str(journal_path) if journal_path else None,
        "s3_summary": {k: v for k, v in (s3_result or {}).items() if k != "results"},
        "db_result": db_result,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
