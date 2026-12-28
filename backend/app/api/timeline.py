from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Optional
import os

from app.core.database import get_db
from app.core.auth import get_current_user
from app.models.user import User
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.evidence.timeline_engine import TimelineEngine
from app.evidence.forensic_timeline_engine import ForensicTimelineEngine
from app.services.authorization_service import AuthorizationService
from app.services.lead_service import LeadService

router = APIRouter(prefix="/cases", tags=["Timeline Engine"])


@router.get("/{case_id}/timeline")
async def get_case_timeline(
    case_id: str,
    category: Optional[str] = None,
    source_filename: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    GET /api/cases/{case_id}/timeline
    Returns a chronological investigation timeline for an authorized case.
    Separates verified dated chronological events from undated shell activity.
    """
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=current_user)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = ev_res.scalars().all()
    ev_list = [
        {
            "id": e.id,
            "evidence_id": e.id,
            "file_name": e.file_name,
            "file_path": e.file_path,
            "file_type": e.file_type,
            "mime_type": e.mime_type,
            "hash_sha256": e.hash_sha256,
            "extracted_metadata": e.extracted_metadata,
        }
        for e in evidence_items
    ]

    from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
    case_profile = LeadService.get_case_profile(case_obj, ev_list)
    is_linux = LeadService.is_linux_forensic_case(case_obj, ev_list)

    if case_profile == CASE_PROFILE_WINDOWS_004:
        # Windows Case 004 must never fall through to Linux or synthetic timeline engines.
        finding_res = await db.execute(
            select(Finding).filter(Finding.case_id == case_id, Finding.finding_type == "WINDOWS_TIMELINE_EVENT")
        )
        dated = []
        undated = []
        for f in finding_res.scalars().all():
            item = dict(f.content) if isinstance(f.content, dict) else {}
            if item.get("event_timestamp"):
                dated.append(item)
            else:
                undated.append(item)
        dated.sort(key=lambda x: str(x.get("event_timestamp") or ""))
        overlaps, gaps, conflicts = [], [], []
        summary_msg = (
            f"Windows profile ({case_profile}): returned {len(dated)} dated and {len(undated)} undated persisted events. "
            "No Linux or synthetic timeline fallback applied."
        )
    elif is_linux:
        recon = ForensicTimelineEngine.reconstruct_from_artifacts(
            evidence_items=ev_list,
            case_id=case_id,
        )
        dated = [e.model_dump() for e in recon.get("dated_events", [])]
        undated = [e.model_dump() for e in recon.get("undated_events", [])]
        retrieval_errors = recon.get("retrieval_errors", [])
        if not dated and not undated and retrieval_errors:
            raise HTTPException(
                status_code=503,
                detail=f"Timeline reconstruction failed: unable to retrieve {len(retrieval_errors)} evidence artifact(s) from storage.",
            )
        overlaps, gaps, conflicts = [], [], []
        summary_msg = (
            f"Reconstructed {len(dated)} dated events (sorted UTC) and "
            f"{len(undated)} undated sequential shell entries from Linux forensic artifacts."
        )
    else:
        # Check ForensicTimelineEngine first in case mixed text logs exist; fallback to TimelineEngine for synthetic cases
        recon = ForensicTimelineEngine.reconstruct_from_artifacts(
            evidence_items=ev_list,
            case_id=case_id,
        )
        dated = [e.model_dump() for e in recon.get("dated_events", [])]
        undated = [e.model_dump() for e in recon.get("undated_events", [])]

        finding_res = await db.execute(select(Finding).filter(Finding.case_id == case_id))
        raw_findings = [
            {"id": f.id, "evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content}
            for f in finding_res.scalars().all()
        ]
        synthetic_dir = (
            "./data/synthetic_cases/case_001"
            if case_obj.case_number == "CASE-2026-CYGNUS" and os.path.exists("./data/synthetic_cases/case_001")
            else None
        )
        tl_res = TimelineEngine.build_timeline(ev_list, raw_findings, synthetic_dir)
        overlaps = tl_res.get("temporal_overlaps", [])
        gaps = tl_res.get("suspicious_gaps", [])
        conflicts = tl_res.get("conflicting_timestamps", [])
        if not dated:
            for item in tl_res.get("timeline", []):
                dated.append({
                    **item,
                    "event_timestamp": item.get("timestamp"),
                    "source_filename": item.get("source_evidence", "Evidence File"),
                    "source_line_reference": "",
                    "normalized_description": item.get("description"),
                    "category": item.get("event_type", "SYSTEM_ACTIVITY"),
                    "timestamp_timezone": "UTC",
                    "timestamp_precision": "SECOND",
                    "verification_status": "DIRECTLY_OBSERVED",
                })
        summary_msg = tl_res.get(
            "analysis_summary",
            f"Reconstructed {len(dated)} chronological timeline events.",
        )

    if category:
        dated = [e for e in dated if str(e.get("category", "")).upper() == category.upper()]
        undated = [e for e in undated if str(e.get("category", "")).upper() == category.upper()]
    if source_filename:
        dated = [e for e in dated if source_filename.lower() in str(e.get("source_filename", "")).lower()]
        undated = [e for e in undated if source_filename.lower() in str(e.get("source_filename", "")).lower()]

    return {
        "status": "success",
        "case_id": case_id,
        "case_number": case_obj.case_number,
        "case_profile": case_profile,
        "title": case_obj.title,
        "total_events": len(dated) + len(undated),
        "total_dated": len(dated),
        "total_undated": len(undated),
        "dated_events": dated,
        "undated_activity": undated,
        "timeline": dated,
        "temporal_overlaps": overlaps,
        "suspicious_gaps": gaps,
        "conflicting_timestamps": conflicts,
        "analysis_summary": summary_msg,
    }
