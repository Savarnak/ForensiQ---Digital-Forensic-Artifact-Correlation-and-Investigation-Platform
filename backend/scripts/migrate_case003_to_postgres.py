"""
CASE-003 Safe Migration Preparation & Evidence Manifest Utility (Phase B).

Reads CASE-2026-UBUNTU-BENCHMARK-003 from a source SQLite database strictly in
read-only mode (?mode=ro), builds a SHA-256 verified evidence manifest, records
pre-migration audit integrity findings without altering historical hashes, and
executes transactional, idempotent imports into a target database (PostgreSQL or
an isolated SQLite test DB).
"""
import argparse
import asyncio
from datetime import datetime
import hashlib
import json
import ntpath
import os
from pathlib import Path
import posixpath
import shutil
import sqlite3
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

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
from app.models.user import User, UserRole
from app.services.audit_service import AuditService

CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"


def _parse_iso_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1]
    dt = datetime.fromisoformat(text)
    return dt.replace(tzinfo=None)


def _json_load(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    return json.loads(value)


def _sha256_file(path: str) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def export_case_bundle(
    source_db_path: str,
    case_id: str = CASE_003_ID,
    stage_evidence_dir: Optional[str] = None,
    target_evidence_dir: str = "/var/data/forensiq/evidence",
) -> Dict[str, Any]:
    """
    Exports a complete foreign-key-consistent case snapshot and SHA-256 evidence manifest
    from a read-only SQLite connection without modifying source DB or evidence files.
    """
    abs_source = Path(source_db_path).resolve()
    if not abs_source.exists():
        raise FileNotFoundError(f"Source SQLite database not found: {abs_source}")

    conn = sqlite3.connect(f"file:{abs_source.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        case_row = cur.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case_row:
            raise ValueError(f"Case '{case_id}' not found in source database.")

        case_dict = dict(case_row)
        user_ids = [uid for uid in (case_dict.get("created_by_id"), case_dict.get("assigned_investigator_id")) if uid]
        users = []
        if user_ids:
            placeholders = ",".join("?" for _ in user_ids)
            for r in cur.execute(f"SELECT * FROM users WHERE id IN ({placeholders})", tuple(user_ids)).fetchall():
                users.append(dict(r))

        goals = [dict(r) for r in cur.execute("SELECT * FROM investigation_goals WHERE case_id = ? ORDER BY created_at ASC", (case_id,)).fetchall()]
        evidence_rows = [dict(r) for r in cur.execute("SELECT * FROM evidence WHERE case_id = ? ORDER BY uploaded_at ASC, id ASC", (case_id,)).fetchall()]
        entities = [dict(r) for r in cur.execute("SELECT * FROM entities WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,)).fetchall()]
        relationships = [dict(r) for r in cur.execute("SELECT * FROM relationships WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,)).fetchall()]
        runs = [dict(r) for r in cur.execute("SELECT * FROM investigation_runs WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,)).fetchall()]
        tasks = [dict(r) for r in cur.execute("SELECT * FROM investigation_tasks WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,)).fetchall()]
        findings = [dict(r) for r in cur.execute("SELECT * FROM findings WHERE case_id = ? ORDER BY extracted_at ASC, id ASC", (case_id,)).fetchall()]
        leads = [dict(r) for r in cur.execute("SELECT * FROM leads WHERE case_id = ? ORDER BY created_at ASC, id ASC", (case_id,)).fetchall()]
        audit_events = [
            dict(r)
            for r in cur.execute(
                "SELECT * FROM audit_events WHERE case_id = ? ORDER BY sequence_number ASC, timestamp ASC",
                (case_id,),
            ).fetchall()
        ]
    finally:
        conn.close()

    # Decode JSON columns cleanly
    for ev in evidence_rows:
        ev["extracted_metadata"] = _json_load(ev.get("extracted_metadata"), {})
    for ent in entities:
        ent["properties"] = _json_load(ent.get("properties"), {})
    for rel in relationships:
        rel["properties"] = _json_load(rel.get("properties"), {})
    for t in tasks:
        t["result"] = _json_load(t.get("result"), None) if t.get("result") is not None else None
    for f in findings:
        f["content"] = _json_load(f.get("content"), {})
        f["provenance"] = _json_load(f.get("provenance"), {})
    for l in leads:
        for col, default in [
            ("supporting_evidence_ids", []),
            ("supporting_findings", []),
            ("reasoning_factors", []),
            ("reasoning_chain", []),
            ("next_recommended_actions", []),
            ("analysis_details", {}),
        ]:
            l[col] = _json_load(l.get(col), default)
    for ae in audit_events:
        ae["details"] = _json_load(ae.get("details"), {})

    # Build Evidence Manifest & optional non-destructive staging copy
    manifest: List[Dict[str, Any]] = []
    if stage_evidence_dir:
        os.makedirs(stage_evidence_dir, exist_ok=True)

    for ev in evidence_rows:
        orig_path = ev["file_path"]
        basename = ntpath.basename(orig_path.replace("\\", "/"))
        dest_posix = posixpath.join(target_evidence_dir.rstrip("/"), basename)
        object_key = f"cases/{case_id}/evidence/{basename}"

        entry: Dict[str, Any] = {
            "evidence_id": ev["id"],
            "file_name": ev["file_name"],
            "original_path": orig_path,
            "destination_path": dest_posix,
            "object_key": object_key,
            "expected_size_bytes": int(ev["file_size_bytes"]) if ev.get("file_size_bytes") else None,
            "actual_size_bytes": None,
            "db_sha256": ev.get("hash_sha256"),
            "computed_sha256": None,
            "status": "MISSING_SOURCE",
        }
        if os.path.exists(orig_path):
            actual_sz = os.path.getsize(orig_path)
            computed_hash = _sha256_file(orig_path)
            entry["actual_size_bytes"] = actual_sz
            entry["computed_sha256"] = computed_hash
            if ev.get("hash_sha256") and computed_hash != ev["hash_sha256"]:
                entry["status"] = "HASH_MISMATCH"
            else:
                entry["status"] = "VERIFIED_INTACT"
                if stage_evidence_dir:
                    staged_path = os.path.join(stage_evidence_dir, basename)
                    if not os.path.exists(staged_path):
                        shutil.copy2(orig_path, staged_path)
                    staged_hash = _sha256_file(staged_path)
                    entry["staged_path"] = staged_path
                    entry["status"] = "COPIED_AND_VERIFIED" if staged_hash == computed_hash else "STAGED_HASH_MISMATCH"
        manifest.append(entry)

    # Pre-migration audit integrity assessment (non-mutating)
    pre_seq_zero = sum(1 for a in audit_events if (a.get("sequence_number") or 0) == 0)
    pre_audit_report = {
        "total_records": len(audit_events),
        "sequence_zero_records": pre_seq_zero,
        "chained_records": len(audit_events) - pre_seq_zero,
        "legacy_argus_actor_records": sum(1 for a in audit_events if str(a.get("actor", "")).startswith("ARGUS")),
    }

    return {
        "case": case_dict,
        "users": users,
        "investigation_goals": goals,
        "evidence": evidence_rows,
        "entities": entities,
        "relationships": relationships,
        "investigation_runs": runs,
        "investigation_tasks": tasks,
        "findings": findings,
        "leads": leads,
        "audit_events": audit_events,
        "evidence_manifest": manifest,
        "pre_migration_audit_report": pre_audit_report,
    }


def upload_manifest_to_s3(
    manifest: List[Dict[str, Any]],
    s3_client: Any,
    bucket: str,
) -> List[Dict[str, Any]]:
    """
    Idempotently uploads verified CASE-003 evidence files to S3-compatible object storage.
    Never overwrites an existing object without verifying its identity and SHA-256 hash.
    """
    from botocore.exceptions import ClientError

    results: List[Dict[str, Any]] = []
    for entry in manifest:
        orig_path = entry["original_path"]
        object_key = entry["object_key"]
        expected_sha = entry.get("db_sha256") or entry.get("computed_sha256")
        if not os.path.isfile(orig_path):
            raise FileNotFoundError(f"Source evidence file missing: {orig_path}")

        with open(orig_path, "rb") as f:
            raw_bytes = f.read()
        local_sha = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha and local_sha != expected_sha:
            raise RuntimeError(f"Source SHA-256 mismatch for {entry['file_name']}: {local_sha} != {expected_sha}")

        exists = False
        try:
            s3_client.head_object(Bucket=bucket, Key=object_key)
            exists = True
        except ClientError as ce:
            code = str(ce.response.get("Error", {}).get("Code", ""))
            if code not in ("404", "NoSuchKey", "NotFound"):
                raise

        if exists:
            remote_bytes = s3_client.get_object(Bucket=bucket, Key=object_key)["Body"].read()
            remote_sha = hashlib.sha256(remote_bytes).hexdigest()
            if remote_sha != local_sha:
                raise RuntimeError(
                    f"Refusing to overwrite existing S3 object '{object_key}': "
                    f"remote SHA-256 ({remote_sha}) != source ({local_sha})."
                )
            results.append({"evidence_id": entry["evidence_id"], "object_key": object_key, "status": "SKIPPED_VERIFIED"})
            continue

        s3_client.put_object(Bucket=bucket, Key=object_key, Body=raw_bytes)
        verify_bytes = s3_client.get_object(Bucket=bucket, Key=object_key)["Body"].read()
        verify_sha = hashlib.sha256(verify_bytes).hexdigest()
        if verify_sha != local_sha:
            raise RuntimeError(f"Post-upload SHA-256 verification failed for '{object_key}'.")
        results.append({"evidence_id": entry["evidence_id"], "object_key": object_key, "status": "UPLOADED_AND_VERIFIED"})

    return results


async def import_case_bundle(
    bundle: Dict[str, Any],
    target_db_url: str,
    target_evidence_dir: str = "/var/data/forensiq/evidence",
    simulate_failure: bool = False,
    use_object_keys: bool = False,
) -> Dict[str, Any]:
    """
    Imports an exported CASE-003 bundle transactionally into target_db_url.
    Idempotent on existing case_id / case_number and preserves historical audit hashes verbatim.
    """
    normalized_url = Settings.normalize_database_url(target_db_url)
    engine = create_async_engine(normalized_url, future=True)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        async with session_factory() as session:
            async with session.begin():
                case_data = bundle["case"]
                existing = (
                    await session.execute(
                        select(Case).filter(
                            (Case.id == case_data["id"]) | (Case.case_number == case_data["case_number"])
                        )
                    )
                ).scalars().first()
                if existing:
                    return {
                        "status": "ALREADY_EXISTS_SKIPPED",
                        "case_id": existing.id,
                        "case_number": existing.case_number,
                    }

                # 1. Insert referenced users safely if absent
                user_id_map: Dict[str, str] = {}
                for u in bundle["users"]:
                    existing_user = (
                        await session.execute(
                            select(User).filter(
                                (User.id == u["id"]) | (User.username == u["username"]) | (User.email == u["email"])
                            )
                        )
                    ).scalars().first()
                    if existing_user:
                        user_id_map[u["id"]] = existing_user.id
                    else:
                        session.add(
                            User(
                                id=u["id"],
                                username=u["username"],
                                email=u["email"],
                                hashed_password=u["hashed_password"],
                                role=UserRole(u["role"]),
                                is_active=bool(u["is_active"]),
                                created_at=_parse_iso_dt(u["created_at"]),
                                updated_at=_parse_iso_dt(u["updated_at"]),
                            )
                        )
                        user_id_map[u["id"]] = u["id"]
                await session.flush()

                # 2. Insert Case
                session.add(
                    Case(
                        id=case_data["id"],
                        case_number=case_data["case_number"],
                        title=case_data["title"],
                        description=case_data.get("description"),
                        status=CaseStatus(case_data["status"]),
                        created_by_id=user_id_map.get(case_data.get("created_by_id")),
                        assigned_investigator_id=user_id_map.get(case_data.get("assigned_investigator_id")),
                        created_at=_parse_iso_dt(case_data["created_at"]),
                        updated_at=_parse_iso_dt(case_data["updated_at"]),
                    )
                )
                await session.flush()

                # 3. Goals
                for g in bundle["investigation_goals"]:
                    session.add(
                        InvestigationGoal(
                            id=g["id"],
                            case_id=g["case_id"],
                            goal_text=g["goal_text"],
                            priority=g["priority"],
                            status=g["status"],
                            created_at=_parse_iso_dt(g["created_at"]),
                            updated_at=_parse_iso_dt(g["updated_at"]),
                        )
                    )

                # 4. Evidence (rewrite target path to object_key or POSIX target_evidence_dir, preserving hash/metadata)
                for ev in bundle["evidence"]:
                    basename = ntpath.basename(ev["file_path"].replace("\\", "/"))
                    target_path = (
                        f"cases/{ev['case_id']}/evidence/{basename}"
                        if use_object_keys
                        else posixpath.join(target_evidence_dir.rstrip("/"), basename)
                    )
                    session.add(
                        Evidence(
                            id=ev["id"],
                            case_id=ev["case_id"],
                            file_name=ev["file_name"],
                            file_path=target_path,
                            file_type=ev["file_type"],
                            mime_type=ev.get("mime_type"),
                            hash_sha256=ev.get("hash_sha256"),
                            file_size_bytes=ev.get("file_size_bytes"),
                            uploaded_at=_parse_iso_dt(ev["uploaded_at"]),
                            extracted_metadata=ev.get("extracted_metadata") or {},
                        )
                    )

                # 5. Entities
                for ent in bundle["entities"]:
                    session.add(
                        Entity(
                            id=ent["id"],
                            case_id=ent["case_id"],
                            entity_type=ent["entity_type"],
                            name=ent["name"],
                            identifier=ent.get("identifier"),
                            properties=ent.get("properties") or {},
                            created_at=_parse_iso_dt(ent["created_at"]),
                        )
                    )
                await session.flush()

                # 6. Relationships (after entities exist)
                for rel in bundle["relationships"]:
                    session.add(
                        Relationship(
                            id=rel["id"],
                            case_id=rel["case_id"],
                            source_entity_id=rel["source_entity_id"],
                            target_entity_id=rel["target_entity_id"],
                            relationship_type=rel["relationship_type"],
                            confidence=float(rel["confidence"]),
                            properties=rel.get("properties") or {},
                            created_at=_parse_iso_dt(rel["created_at"]),
                        )
                    )

                # 7. Runs
                for run in bundle["investigation_runs"]:
                    session.add(
                        InvestigationRun(
                            id=run["id"],
                            case_id=run["case_id"],
                            goal_id=run.get("goal_id"),
                            status=run["status"],
                            summary=run.get("summary"),
                            created_at=_parse_iso_dt(run["created_at"]),
                            completed_at=_parse_iso_dt(run.get("completed_at")),
                        )
                    )
                await session.flush()

                # 8. Tasks
                for t in bundle["investigation_tasks"]:
                    session.add(
                        InvestigationTask(
                            id=t["id"],
                            investigation_run_id=t["investigation_run_id"],
                            case_id=t["case_id"],
                            tool_name=t["tool_name"],
                            objective=t["objective"],
                            status=t["status"],
                            result=t.get("result"),
                            created_at=_parse_iso_dt(t["created_at"]),
                            updated_at=_parse_iso_dt(t["updated_at"]),
                        )
                    )

                # 9. Findings
                for f in bundle["findings"]:
                    session.add(
                        Finding(
                            id=f["id"],
                            case_id=f["case_id"],
                            evidence_id=f.get("evidence_id"),
                            tool_name=f["tool_name"],
                            finding_type=f["finding_type"],
                            content=f["content"],
                            confidence=float(f["confidence"]),
                            extracted_at=_parse_iso_dt(f["extracted_at"]),
                            provenance=f.get("provenance") or {},
                        )
                    )

                # 10. Leads
                for l in bundle["leads"]:
                    session.add(
                        Lead(
                            id=l["id"],
                            case_id=l["case_id"],
                            title=l["title"],
                            summary=l["summary"],
                            priority=l["priority"],
                            status=LeadStatus(l["status"]),
                            confidence=float(l["confidence"]),
                            supporting_evidence_ids=l.get("supporting_evidence_ids") or [],
                            supporting_findings=l.get("supporting_findings") or [],
                            reasoning_factors=l.get("reasoning_factors") or [],
                            reasoning_chain=l.get("reasoning_chain") or [],
                            next_recommended_actions=l.get("next_recommended_actions") or [],
                            analysis_details=l.get("analysis_details"),
                            disclaimer=l["disclaimer"],
                            created_at=_parse_iso_dt(l["created_at"]),
                            reviewed_at=_parse_iso_dt(l.get("reviewed_at")),
                            reviewed_by=l.get("reviewed_by"),
                            reviewer_notes=l.get("reviewer_notes"),
                        )
                    )

                # 11. Audit Events (strictly verbatim: no hash recomputation, no seq renumbering)
                for ae in bundle["audit_events"]:
                    session.add(
                        AuditEvent(
                            id=ae["id"],
                            case_id=ae["case_id"],
                            sequence_number=int(ae.get("sequence_number") or 0),
                            event_type=ae["event_type"],
                            actor=ae["actor"],
                            details=ae.get("details") or {},
                            timestamp=_parse_iso_dt(ae["timestamp"]),
                            previous_hash=ae.get("previous_hash"),
                            current_hash=ae.get("current_hash") or "",
                        )
                    )

                if simulate_failure:
                    raise RuntimeError("Simulated mid-migration failure to verify ACID rollback.")

        # Post-migration count and verbatim audit verification
        async with session_factory() as verify_db:
            target_audit = (
                await verify_db.execute(
                    select(AuditEvent)
                    .filter(AuditEvent.case_id == bundle["case"]["id"])
                    .order_by(AuditEvent.sequence_number.asc(), AuditEvent.timestamp.asc())
                )
            ).scalars().all()
            chain_status = await AuditService.verify_case_chain(verify_db, bundle["case"]["id"])

        return {
            "status": "MIGRATED",
            "case_id": bundle["case"]["id"],
            "case_number": bundle["case"]["case_number"],
            "counts": {
                "evidence": len(bundle["evidence"]),
                "entities": len(bundle["entities"]),
                "relationships": len(bundle["relationships"]),
                "investigation_goals": len(bundle["investigation_goals"]),
                "investigation_runs": len(bundle["investigation_runs"]),
                "investigation_tasks": len(bundle["investigation_tasks"]),
                "findings": len(bundle["findings"]),
                "leads": len(bundle["leads"]),
                "audit_events": len(target_audit),
            },
            "audit_chain_post_migration": {
                "chain_status": chain_status.get("chain_status"),
                "total_records": chain_status.get("total_records"),
                "legacy_unchained_records": chain_status.get("legacy_unchained_records"),
                "chained_records": chain_status.get("chained_records"),
                "valid_chained_records": chain_status.get("valid_chained_records"),
                "sequence_errors": chain_status.get("sequence_errors"),
                "linkage_errors": chain_status.get("linkage_errors"),
                "hash_mismatches": chain_status.get("hash_mismatches"),
                "verified": chain_status.get("verified"),
                "limitations": chain_status.get("limitations", []),
                "violations_count": len(chain_status.get("violations", [])),
            },
        }
    finally:
        await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe CASE-003 Export / Manifest / Migration Tool")
    parser.add_argument("--source-db", default="argus_local.db")
    parser.add_argument("--target-db-url", help="Target SQLAlchemy async URL (empty for dry-run export)")
    parser.add_argument("--manifest-out", help="Write evidence manifest & pre-migration audit summary JSON")
    parser.add_argument("--stage-evidence-dir", help="Optional directory to stage verified evidence copies")
    parser.add_argument("--target-evidence-dir", default="/var/data/forensiq/evidence")
    parser.add_argument("--upload-s3", action="store_true", help="Upload manifest files idempotently to S3 object storage")
    args = parser.parse_args()

    exported = export_case_bundle(
        source_db_path=args.source_db,
        stage_evidence_dir=args.stage_evidence_dir,
        target_evidence_dir=args.target_evidence_dir,
    )
    s3_upload_results = None
    if args.upload_s3:
        from app.services.evidence_service import EvidenceService
        from app.core.config import settings
        s3_client = EvidenceService._get_s3_client()
        s3_upload_results = upload_manifest_to_s3(
            exported["evidence_manifest"], s3_client, settings.S3_BUCKET_NAME
        )

    summary = {
        "case_id": exported["case"]["id"],
        "case_number": exported["case"]["case_number"],
        "pre_migration_audit_report": exported["pre_migration_audit_report"],
        "evidence_manifest": exported["evidence_manifest"],
        "s3_upload_results": s3_upload_results,
    }
    if args.manifest_out:
        with open(args.manifest_out, "w", encoding="utf-8") as mf:
            json.dump(summary, mf, indent=2)
    if args.target_db_url:
        result = asyncio.run(
            import_case_bundle(
                exported,
                args.target_db_url,
                target_evidence_dir=args.target_evidence_dir,
                use_object_keys=args.upload_s3,
            )
        )
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps({"status": "DRY_RUN_EXPORT_OK", **summary["pre_migration_audit_report"], "manifest_entries": len(summary["evidence_manifest"])}, indent=2))
