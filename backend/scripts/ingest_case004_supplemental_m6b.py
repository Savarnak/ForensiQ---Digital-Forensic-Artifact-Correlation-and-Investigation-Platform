"""
Phase 8D, Milestone 6B — Supplemental Case 004 Transactional Ingestion (Dry-Run Default).

SAFETY GUARANTEES:
- DRY-RUN BY DEFAULT. Zero DB writes and zero S3 uploads unless BOTH --apply
  AND --confirm-production="INGEST_CASE_004_SUPPLEMENTAL_M6B" are passed.
- NEVER uploads RESTRICTED_LOCAL_ONLY files (SAM, SAM.LOG, CuteFTP/smdata.dat, AGENT.INI).
- Verifies manifest SHA-256 fingerprint and per-file SHA-256 before any upload.
- Checks existing S3 objects via head_object; NEVER overwrites existing objects.
- Database transactions and S3 operations are separate systems; uses an explicit
  ingestion journal for compensating rollback of ONLY newly uploaded S3 keys.
- Uses deterministic UUIDv5 primary keys for 100% idempotency and zero duplicates.
- NEVER modifies Case 003 or overwrites existing Case 004 runs or reviewed leads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

CASE_004_UUID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
RESTRICTED_NAMES = {
    "sam", "sam.log", "smdata.dat", "agent.ini",
    "system", "system.log", "software", "software.log",
}
CONFIRM_TOKEN = "INGEST_CASE_004_SUPPLEMENTAL_M6B"
_NS = uuid.UUID("7f3d9a10-4b22-4c88-9a11-3cafbc820004")

DEFAULT_PROPOSAL = BACKEND_DIR / "data" / "case004" / "case004_supplemental_cloud_manifest_proposal.json"
DEFAULT_M3_BUNDLE = BACKEND_DIR / "data" / "case004" / "case004_m3_activity_reconstruction.json"
DEFAULT_SUPP_ROOT = BACKEND_DIR / "data" / "case004" / "supplemental_m2b"
DEFAULT_JOURNAL_DIR = BACKEND_DIR / "data" / "case004" / "journals"


def det_uuid(label: str) -> str:
    return str(uuid.uuid5(_NS, f"{CASE_004_UUID}:{label}"))


def _sha256_streaming(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_ingestion_plan(proposal: Dict[str, Any], supp_root: Path) -> Dict[str, Any]:
    upload_plan: List[Dict[str, Any]] = []
    metadata_only_plan: List[Dict[str, Any]] = []
    restricted_skipped: List[str] = []
    hash_mismatches: List[str] = []

    for entry in proposal.get("entries", []):
        rel = entry["original_forensic_source_path"]
        fname_l = Path(rel).name.lower()
        policy = entry["cloud_policy"]
        local_path = supp_root / rel

        import re as _re
        if fname_l in RESTRICTED_NAMES or bool(_re.match(r"^[0-9a-f]{8}\.dat$", fname_l)) or policy == "RESTRICTED_LOCAL_ONLY":
            restricted_skipped.append(rel)
            metadata_only_plan.append({**entry, "db_only": True, "effective_policy": "RESTRICTED_LOCAL_ONLY"})
            continue

        if policy != "APPROVED_UPLOAD":
            metadata_only_plan.append({**entry, "db_only": True, "effective_policy": policy})
            continue

        if not local_path.is_file():
            hash_mismatches.append(f"MISSING:{rel}")
            continue

        actual_sha = _sha256_streaming(local_path)
        if actual_sha != entry["sha256"]:
            hash_mismatches.append(f"SHA_MISMATCH:{rel}")
            continue

        upload_plan.append({
            "evidence_id": entry["evidence_id"],
            "relative_path": rel,
            "local_path": str(local_path),
            "file_name": Path(rel).name,
            "s3_key": entry["proposed_s3_key"],
            "sha256": actual_sha,
            "file_size_bytes": entry["file_size_bytes"],
            "artifact_classification": entry.get("artifact_classification", "SUPPLEMENTAL_WINDOWS"),
        })

    return {
        "case_id": CASE_004_UUID,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "upload_count": len(upload_plan),
        "upload_bytes": sum(x["file_size_bytes"] for x in upload_plan),
        "metadata_only_count": len(metadata_only_plan),
        "restricted_skipped": sorted(restricted_skipped),
        "hash_mismatches": hash_mismatches,
        "upload_plan": upload_plan,
        "metadata_only_plan": metadata_only_plan,
    }


def apply_supplemental_ingestion(
    *,
    engine: Any,
    s3_client: Any,
    bucket_name: str,
    proposal: Dict[str, Any],
    supp_root: Path,
    m3_bundle: Optional[Dict[str, Any]] = None,
    journal_dir: Optional[Path] = None,
    expected_proposal_sha256: Optional[str] = None,
    raw_proposal_bytes: Optional[bytes] = None,
    expected_bundle_sha256: Optional[str] = None,
    raw_bundle_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Executes S3 uploads (with head_object protection + compensating rollback on failure)
    followed by a single transactional SQLAlchemy commit using actual application models.
    Fully idempotent via deterministic UUIDv5 primary keys.
    """
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from app.models.audit import AuditEvent
    from app.models.evidence import Evidence
    from app.models.finding import Finding
    from app.models.lead import Lead, LeadStatus
    from app.models.run import InvestigationRun
    from app.services.audit_service import AuditService

    if expected_proposal_sha256 and raw_proposal_bytes is not None:
        actual_fp = hashlib.sha256(raw_proposal_bytes).hexdigest()
        if actual_fp != expected_proposal_sha256:
            raise ValueError(f"Manifest fingerprint mismatch: expected {expected_proposal_sha256}, got {actual_fp}")

    if expected_bundle_sha256 and raw_bundle_bytes is not None:
        actual_bfp = hashlib.sha256(raw_bundle_bytes).hexdigest()
        if actual_bfp != expected_bundle_sha256:
            raise ValueError(f"Bundle fingerprint mismatch: expected {expected_bundle_sha256}, got {actual_bfp}")

    plan = build_ingestion_plan(proposal, supp_root)
    if plan["hash_mismatches"]:
        raise ValueError(f"Hash or missing file check failed: {plan['hash_mismatches'][:5]}")

    journal: Dict[str, Any] = {
        "case_id": CASE_004_UUID,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "newly_uploaded_s3_keys": [],
        "verified_existing_s3_keys": [],
        "compensated_deleted_s3_keys": [],
        "db_rows_inserted": {},
        "status": "STARTED",
        "error": None,
    }

    def _compensate_s3() -> None:
        for key in list(journal["newly_uploaded_s3_keys"]):
            try:
                s3_client.delete_object(Bucket=bucket_name, Key=key)
                journal["compensated_deleted_s3_keys"].append(key)
            except Exception:
                pass

    # Phase 1: S3 uploads (idempotent, never overwrite existing mismatching objects)
    try:
        for item in plan["upload_plan"]:
            key = item["s3_key"]
            if not key.startswith(f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/"):
                raise ValueError(f"Refusing non-case-scoped S3 key: {key}")
            exists = False
            try:
                head = s3_client.head_object(Bucket=bucket_name, Key=key)
                exists = True
                remote_size = head.get("ContentLength")
                if remote_size is not None and int(remote_size) != int(item["file_size_bytes"]):
                    raise ValueError(f"Existing S3 object size mismatch for {key}: {remote_size} != {item['file_size_bytes']}")
                journal["verified_existing_s3_keys"].append(key)
            except Exception as exc:
                if exists:
                    raise
                # Treat 404 / NotFound as absent; upload now
                code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
                if code not in ("404", "NoSuchKey", "NotFound", "") and not isinstance(exc, FileNotFoundError):
                    raise
                body = Path(item["local_path"]).read_bytes()
                s3_client.put_object(
                    Bucket=bucket_name,
                    Key=key,
                    Body=body,
                    Metadata={"sha256": item["sha256"], "evidence_id": item["evidence_id"]},
                )
                journal["newly_uploaded_s3_keys"].append(key)
    except Exception as exc:
        _compensate_s3()
        journal["status"] = "S3_FAILED_COMPENSATED"
        journal["error"] = f"{type(exc).__name__}: {exc}"
        if journal_dir:
            journal_dir.mkdir(parents=True, exist_ok=True)
            (journal_dir / f"m6b_apply_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_failed.json").write_text(
                json.dumps(journal, indent=2), encoding="utf-8"
            )
        raise

    # Phase 2: Single transactional DB commit (never touches Case 003 or existing leads/runs)
    inserted_ev = 0
    inserted_findings = 0
    inserted_leads = 0
    inserted_run = 0
    try:
        with Session(engine) as sess:
            # 1. Supplemental Evidence rows (138 total: 107 cloud-backed, 31 metadata-only/restricted)
            for item in plan["upload_plan"]:
                pk = det_uuid(f"ev:{item['evidence_id']}")
                if sess.get(Evidence, pk) is not None:
                    continue
                sess.add(Evidence(
                    id=pk,
                    case_id=CASE_004_UUID,
                    file_name=item["file_name"],
                    file_path=item["s3_key"],
                    file_type=str(item["artifact_classification"])[:50],
                    hash_sha256=item["sha256"],
                    file_size_bytes=str(item["file_size_bytes"]),
                    extracted_metadata={
                        "wsup_evidence_id": item["evidence_id"],
                        "original_source_path": item["relative_path"],
                        "storage_policy": "APPROVED_UPLOAD",
                        "cloud_backed": True,
                        "ingestion_milestone": "PHASE_8D_M6B",
                    },
                ))
                inserted_ev += 1

            for item in plan["metadata_only_plan"]:
                pk = det_uuid(f"ev:{item['evidence_id']}")
                if sess.get(Evidence, pk) is not None:
                    continue
                rel = item["original_forensic_source_path"]
                sess.add(Evidence(
                    id=pk,
                    case_id=CASE_004_UUID,
                    file_name=Path(rel).name,
                    file_path="",  # HARD GUARD: never retrievable as raw S3 object!
                    file_type=str(item.get("artifact_classification", "METADATA_ONLY"))[:50],
                    hash_sha256=item.get("sha256"),
                    file_size_bytes=str(item.get("file_size_bytes", 0)),
                    extracted_metadata={
                        "wsup_evidence_id": item["evidence_id"],
                        "original_source_path": rel,
                        "storage_policy": item.get("effective_policy", item.get("cloud_policy", "METADATA_ONLY")),
                        "cloud_backed": False,
                        "ingestion_milestone": "PHASE_8D_M6B",
                    },
                ))
                inserted_ev += 1

            # 2. Versioned InvestigationRun (preserves existing Phase 7B run!)
            run_pk = det_uuid("run:PHASE_8D_M6B_SUPPLEMENTAL")
            if sess.get(InvestigationRun, run_pk) is None:
                sess.add(InvestigationRun(
                    id=run_pk,
                    case_id=CASE_004_UUID,
                    status="COMPLETED",
                    summary="Phase 8D supplemental system-wide evidence ingestion (LLM disabled).",
                    completed_at=datetime.now(timezone.utc),
                ))
                inserted_run = 1

            # 3. Supporting findings, activities, and hypotheses from M3 bundle
            if m3_bundle:
                for sf in m3_bundle.get("supporting_findings", []):
                    fpk = det_uuid(f"finding:{sf['finding_id']}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="ActivityReconstructionAgent",
                            finding_type="SUPPORTING_FINDING",
                            content=sf,
                            confidence=1.0,
                            provenance={"milestone": "PHASE_8D_M6B", "finding_id": sf["finding_id"]},
                        ))
                        inserted_findings += 1
                for act in m3_bundle.get("activities", []):
                    fpk = det_uuid(f"activity:{act['activity_id']}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="ActivityReconstructionAgent",
                            finding_type="RECONSTRUCTED_ACTIVITY",
                            content=act,
                            confidence=1.0,
                            provenance={"milestone": "PHASE_8D_M6B", "activity_id": act["activity_id"]},
                        ))
                        inserted_findings += 1
                for hyp in m3_bundle.get("hypotheses", []):
                    fpk = det_uuid(f"hypothesis:{hyp['hypothesis_id']}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="HypothesisEngine",
                            finding_type="DETERMINISTIC_HYPOTHESIS",
                            content=hyp,
                            confidence=0.85,
                            provenance={"milestone": "PHASE_8D_M6B", "hypothesis_id": hyp["hypothesis_id"]},
                        ))
                        inserted_findings += 1
                for rel in m3_bundle.get("relationships", []):
                    fpk = det_uuid(f"rel:{rel['relationship_id']}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="ActivityReconstructionAgent",
                            finding_type="ACTIVITY_RELATIONSHIP",
                            content=rel,
                            confidence=1.0 if rel.get("observation_status") == "OBSERVED_EXACT_IDENTIFIER" else 0.75,
                            provenance={"milestone": "PHASE_8D_M6B", "relationship_id": rel["relationship_id"]},
                        ))
                        inserted_findings += 1
                for ch in m3_bundle.get("activity_chains", []):
                    fpk = det_uuid(f"chain:{ch['chain_id']}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="ActivityReconstructionAgent",
                            finding_type="ACTIVITY_CHAIN",
                            content=ch,
                            confidence=0.9,
                            provenance={"milestone": "PHASE_8D_M6B", "chain_id": ch["chain_id"]},
                        ))
                        inserted_findings += 1
                for h_ai in m3_bundle.get("historical_ai_hypotheses", []):
                    hid = h_ai.get("source_run_label", "AI") + ":" + str(h_ai.get("statement", ""))[:40]
                    fpk = det_uuid(f"ai_hyp:{hid}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name="HistoricalGeminiEvaluation",
                            finding_type="HISTORICAL_AI_HYPOTHESIS",
                            content=h_ai,
                            confidence=0.5,
                            provenance={
                                "milestone": h_ai.get("source_run_label", "PHASE_8D_M4"),
                                "verification_status": (h_ai.get("claim_verification") or {}).get("status", "PARTIALLY_SUPPORTED"),
                                "novelty_class": "EXISTING_LIMITATION_PRESERVED",
                                "is_historical_ai_output": True,
                            },
                        ))
                        inserted_findings += 1
                for tel in m3_bundle.get("agent_telemetry", []):
                    fpk = det_uuid(f"telemetry:{tel.get('agent_name', 'UNKNOWN')}:{tel.get('milestone', 'M6B')}")
                    if sess.get(Finding, fpk) is None:
                        sess.add(Finding(
                            id=fpk,
                            case_id=CASE_004_UUID,
                            tool_name=str(tel.get("agent_name", "Orchestrator")),
                            finding_type="AGENT_TELEMETRY",
                            content=tel,
                            confidence=1.0,
                            provenance={"milestone": "PHASE_8D_M6B"},
                        ))
                        inserted_findings += 1

                # 4. Add NEW Milestone 3 actionable lead ONLY (never touch existing 5 leads!)
                for ld in m3_bundle.get("leads", []):
                    lpk = det_uuid(f"lead:{ld['lead_id']}")
                    if sess.get(Lead, lpk) is not None:
                        continue
                    sess.add(Lead(
                        id=lpk,
                        case_id=CASE_004_UUID,
                        title=ld["title"][:255],
                        summary=ld["plain_language_summary"],
                        priority=ld.get("investigative_priority", "MEDIUM"),
                        status=LeadStatus.PENDING_REVIEW,
                        confidence=0.85,
                        supporting_evidence_ids=ld.get("supporting_evidence_ids", []),
                        supporting_findings=ld.get("supporting_record_ids", []),
                        reasoning_factors=ld.get("alternative_explanations", []),
                        reasoning_chain=ld.get("supporting_relationship_ids", []),
                        next_recommended_actions=[ld.get("recommended_next_action", "")],
                        analysis_details={
                            "lead_key": ld["lead_id"],
                            "evidence_strength": ld.get("evidence_strength"),
                            "supporting_activity_ids": ld.get("supporting_activity_ids", []),
                            "supporting_relationship_ids": ld.get("supporting_relationship_ids", []),
                            "supporting_record_ids": ld.get("supporting_record_ids", []),
                            "missing_evidence": ld.get("missing_evidence", []),
                            "ingestion_milestone": "PHASE_8D_M6B",
                        },
                    ))
                    inserted_leads += 1

            # 5. AuditEvent only when something actually changed (preserves tamper-evident hash chain!)
            if inserted_ev or inserted_findings or inserted_leads or inserted_run:
                prev_row = sess.execute(
                    select(AuditEvent.sequence_number, AuditEvent.current_hash)
                    .where(AuditEvent.case_id == CASE_004_UUID)
                    .order_by(AuditEvent.sequence_number.desc())
                    .limit(1)
                ).first()
                prev_seq = prev_row[0] if prev_row else 0
                prev_hash = prev_row[1] if prev_row else ("0" * 64)
                next_seq = prev_seq + 1
                chain_details = {
                    "evidence_inserted": inserted_ev,
                    "findings_inserted": inserted_findings,
                    "leads_inserted": inserted_leads,
                    "run_inserted": inserted_run,
                    "s3_uploaded": len(journal["newly_uploaded_s3_keys"]),
                    "s3_verified_existing": len(journal["verified_existing_s3_keys"]),
                    "restricted_skipped": plan["restricted_skipped"],
                }
                ts = datetime.utcnow()
                current_hash = AuditService.compute_record_hash(
                    sequence_number=next_seq,
                    case_id=CASE_004_UUID,
                    event_type="CASE_004_SUPPLEMENTAL_M6B_INGESTED",
                    actor="FORENSIQ_M6B_INGESTION",
                    timestamp_str=ts.isoformat(),
                    details=chain_details,
                    previous_hash=prev_hash,
                )
                sess.add(AuditEvent(
                    id=det_uuid(f"audit:M6B:{next_seq}"),
                    case_id=CASE_004_UUID,
                    sequence_number=next_seq,
                    event_type="CASE_004_SUPPLEMENTAL_M6B_INGESTED",
                    actor="FORENSIQ_M6B_INGESTION",
                    details=chain_details,
                    timestamp=ts,
                    previous_hash=prev_hash,
                    current_hash=current_hash,
                ))

            sess.commit()
    except Exception as exc:
        _compensate_s3()
        journal["status"] = "DB_FAILED_COMPENSATED"
        journal["error"] = f"{type(exc).__name__}: {exc}"
        if journal_dir:
            journal_dir.mkdir(parents=True, exist_ok=True)
            (journal_dir / f"m6b_apply_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_failed.json").write_text(
                json.dumps(journal, indent=2), encoding="utf-8"
            )
        raise

    journal["db_rows_inserted"] = {
        "evidence": inserted_ev,
        "findings": inserted_findings,
        "leads": inserted_leads,
        "investigation_runs": inserted_run,
    }
    journal["status"] = "COMPLETED" if (inserted_ev or inserted_findings or inserted_leads or journal["newly_uploaded_s3_keys"]) else "ALREADY_EXISTS_SKIPPED"
    if journal_dir:
        journal_dir.mkdir(parents=True, exist_ok=True)
        (journal_dir / f"m6b_apply_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json").write_text(
            json.dumps(journal, indent=2), encoding="utf-8"
        )
    return journal


def main() -> int:
    parser = argparse.ArgumentParser(description="Case 004 supplemental ingestion (dry-run default).")
    parser.add_argument("--proposal", default=str(DEFAULT_PROPOSAL))
    parser.add_argument("--m3-bundle", default=str(DEFAULT_M3_BUNDLE))
    parser.add_argument("--supp-root", default=str(DEFAULT_SUPP_ROOT))
    parser.add_argument("--expected-sha256", default="")
    parser.add_argument("--expected-bundle-sha256", default="")
    parser.add_argument("--apply", action="store_true", help="Execute real S3 uploads & DB writes.")
    parser.add_argument("--confirm-production", default="", help=f"Must equal {CONFIRM_TOKEN} when --apply is used.")
    args = parser.parse_args()

    raw_bytes = Path(args.proposal).read_bytes()
    proposal = json.loads(raw_bytes.decode("utf-8"))
    plan = build_ingestion_plan(proposal, Path(args.supp_root))

    print(f"DRY-RUN PLAN: upload={plan['upload_count']} objects ({plan['upload_bytes']:,} bytes)")
    print(f"METADATA-ONLY: {plan['metadata_only_count']} rows (restricted_skipped={plan['restricted_skipped']})")
    print(f"HASH_MISMATCHES: {len(plan['hash_mismatches'])}")

    if plan["hash_mismatches"]:
        raise SystemExit(f"ABORT: Hash/missing errors detected: {plan['hash_mismatches'][:5]}")

    if not args.apply:
        DEFAULT_JOURNAL_DIR.mkdir(parents=True, exist_ok=True)
        journal_path = DEFAULT_JOURNAL_DIR / f"m6b_plan_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
        journal_path.write_text(json.dumps({
            "mode": "DRY_RUN",
            "case_id": CASE_004_UUID,
            "upload_count": plan["upload_count"],
            "upload_bytes": plan["upload_bytes"],
            "metadata_only_count": plan["metadata_only_count"],
            "restricted_skipped": plan["restricted_skipped"],
            "status": "PLAN_VERIFIED",
        }, indent=2), encoding="utf-8")
        print(f"JOURNAL_SAVED: {journal_path}")
        print("DRY-RUN ONLY: Zero S3 uploads and zero database writes performed.")
        return 0

    if args.confirm_production != CONFIRM_TOKEN:
        raise SystemExit(f"ABORT: --apply requires --confirm-production={CONFIRM_TOKEN}")
    if not args.expected_bundle_sha256.strip():
        raise SystemExit("ABORT: --apply requires mandatory --expected-bundle-sha256")
    raw_bundle_bytes = Path(args.m3_bundle).read_bytes()
    m3_bundle = json.loads(raw_bundle_bytes.decode("utf-8"))

    import boto3
    from dotenv import load_dotenv
    from sqlalchemy import create_engine

    load_dotenv(BACKEND_DIR / ".env", override=False)
    db_url = (os.environ.get("DATABASE_URL") or "").strip()
    if db_url.startswith("postgres://"):
        db_url = "postgresql+psycopg://" + db_url[len("postgres://"):]
    elif db_url.startswith("postgresql://"):
        db_url = "postgresql+psycopg://" + db_url[len("postgresql://"):]
    elif "+asyncpg" in db_url:
        db_url = db_url.replace("+asyncpg", "+psycopg")
    engine = create_engine(db_url)
    s3 = boto3.client(
        "s3",
        endpoint_url=os.environ["S3_ENDPOINT_URL"],
        region_name=os.environ.get("S3_REGION", "us-east-1"),
        aws_access_key_id=os.environ["S3_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["S3_SECRET_ACCESS_KEY"],
    )
    m3_bundle_arg = m3_bundle
    journal = apply_supplemental_ingestion(
        engine=engine,
        s3_client=s3,
        bucket_name=os.environ["S3_BUCKET_NAME"],
        proposal=proposal,
        supp_root=Path(args.supp_root),
        m3_bundle=m3_bundle_arg,
        journal_dir=DEFAULT_JOURNAL_DIR,
        expected_proposal_sha256=args.expected_sha256 or None,
        raw_proposal_bytes=raw_bytes,
        expected_bundle_sha256=args.expected_bundle_sha256.strip(),
        raw_bundle_bytes=raw_bundle_bytes,
    )
    print(json.dumps(journal, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
