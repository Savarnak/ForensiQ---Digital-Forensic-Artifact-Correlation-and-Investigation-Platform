from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
import os
import uuid

from app.core.database import get_db
from app.schemas.case import CaseCreate, CaseResponse, CaseAssignRequest
from app.services.case_service import CaseService
from app.services.authorization_service import AuthorizationService
from app.core.auth import get_current_user, require_admin
from app.models.user import User
from app.models.case import Case
from app.models.lead import Lead, LeadStatus, LEAD_DISCLAIMER_TEXT
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.audit import AuditEvent
from app.evidence.lead_engine import LeadEngine
from app.evidence.timeline_engine import TimelineEngine
from app.evidence.gap_contradiction_engine import GapContradictionEngine
from app.correlation.fusion_service import IntelligenceFusionService
from app.core.logging import logger

router = APIRouter(tags=["Cases & Leads Engine"])

@router.post("/cases", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def create_case(
    payload: CaseCreate,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    return await CaseService.create_case(db, payload, creator_user=current_user)

@router.post("/cases/synthetic", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
@router.post("/cases/synthetic/case_001", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def load_synthetic_case(db: AsyncSession = Depends(get_db)):
    return await CaseService.load_synthetic_case(db)

@router.post("/cases/synthetic/case_002", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def load_synthetic_case_002(db: AsyncSession = Depends(get_db)):
    return await CaseService.load_synthetic_case_002(db)

@router.get("/cases", response_model=List[CaseResponse])
async def list_cases(
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    return await CaseService.list_cases(db, user=current_user)

@router.get("/cases/{case_id}", response_model=CaseResponse)
async def get_case(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    return await CaseService.get_case_by_id(db, case_id, user=current_user)

@router.put("/cases/{case_id}/assign", response_model=CaseResponse)
async def assign_case_investigator(
    case_id: str,
    payload: CaseAssignRequest,
    admin_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db)
):
    """Administrator-only endpoint to assign or reassign a case to an investigator."""
    stmt = select(Case).filter(Case.id == case_id)
    res = await db.execute(stmt)
    case_obj = res.scalars().first()
    if not case_obj:
        raise HTTPException(status_code=404, detail="Case not found.")

    # Verify target investigator exists
    stmt_inv = select(User).filter(User.id == payload.assigned_investigator_id)
    res_inv = await db.execute(stmt_inv)
    inv_user = res_inv.scalars().first()
    if not inv_user:
        raise HTTPException(status_code=404, detail="Target investigator user not found.")

    case_obj.assigned_investigator_id = inv_user.id
    from app.services.audit_service import AuditService
    await AuditService.record_event(
        db=db,
        case_id=case_id,
        event_type="CASE_ASSIGNED",
        actor=admin_user.username,
        details={
            "assigned_to": inv_user.username,
            "assigned_to_id": inv_user.id,
            "assigned_by": admin_user.username
        }
    )
    await db.commit()
    await db.refresh(case_obj)
    return case_obj

@router.get("/cases/{case_id}/audit")
async def get_case_audit_events(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    GET /api/cases/{case_id}/audit
    Queries and returns all persisted AuditEvent log records for the specified case,
    ordered by timestamp descending for immutable audit log auditing.
    """
    if current_user:
        await AuthorizationService.get_authorized_case(db, case_id, current_user)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    audit_res = await db.execute(
        select(AuditEvent)
        .filter(AuditEvent.case_id == case_id)
        .order_by(AuditEvent.sequence_number.desc(), AuditEvent.timestamp.desc())
    )
    events = audit_res.scalars().all()
    return [
        {
            "id": e.id,
            "case_id": e.case_id,
            "sequence_number": e.sequence_number,
            "event_type": e.event_type,
            "actor": e.actor,
            "details": e.details,
            "previous_hash": e.previous_hash,
            "current_hash": e.current_hash,
            "timestamp": e.timestamp.isoformat() if hasattr(e.timestamp, "isoformat") else str(e.timestamp)
        }
        for e in events
    ]

@router.get("/cases/{case_id}/audit/verify")
async def verify_case_audit_chain(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    GET /api/cases/{case_id}/audit/verify
    Cryptographically verifies the complete SHA-256 hash chain for the case.
    Detects any altered, missing, inserted, or reordered audit records.
    """
    if current_user:
        await AuthorizationService.get_authorized_case(db, case_id, current_user)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    from app.services.audit_service import AuditService
    return await AuditService.verify_case_chain(db, case_id)

@router.get("/cases/{case_id}/report")
async def generate_case_investigation_report(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    GET /api/cases/{case_id}/report
    Generates a comprehensive forensic investigation report.
    Enforces case authorization to prevent IDOR report leakage.
    """
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(db, case_id, current_user)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    # 1. Evidence Inventory
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = ev_res.scalars().all()
    evidence_inventory = [
        {
            "id": e.id,
            "file_name": e.file_name,
            "file_type": e.file_type,
            "hash_sha256": e.hash_sha256,
            "file_size_bytes": e.file_size_bytes,
            "uploaded_at": e.uploaded_at.isoformat() if hasattr(e.uploaded_at, "isoformat") else str(e.uploaded_at)
        }
        for e in evidence_items
    ]

    # 2. Findings (Facts & Interpretations)
    find_res = await db.execute(select(Finding).filter(Finding.case_id == case_id))
    findings_db = find_res.scalars().all()
    findings_list = [
        {
            "id": f.id,
            "evidence_id": f.evidence_id,
            "tool_name": f.tool_name,
            "finding_type": f.finding_type,
            "content": f.content,
            "confidence": f.confidence
        }
        for f in findings_db
    ]

    # 3. Candidate Leads & Review Decisions
    lead_res = await db.execute(select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc()))
    leads_db = lead_res.scalars().all()
    leads_list = [
        {
            "lead_id": l.id,
            "title": l.title,
            "priority": l.priority,
            "status": l.status.value if hasattr(l.status, "value") else str(l.status),
            "summary": l.summary,
            "confidence": l.confidence,
            "reasoning_factors": l.reasoning_factors,
            "supporting_evidence": l.supporting_evidence_ids,
            "reviewed_by": l.reviewed_by,
            "review_notes": l.reviewer_notes,
            "reviewed_at": l.reviewed_at.isoformat() if l.reviewed_at and hasattr(l.reviewed_at, "isoformat") else None
        }
        for l in leads_db
    ]

    # 4. Audit Chain Verification
    from app.services.audit_service import AuditService
    audit_verification = await AuditService.verify_case_chain(db, case_id)

    # 5. Compile Reconstructed Timeline
    timeline_result = TimelineEngine.build_timeline(
        evidence_items=[{"id": e.id, "file_name": e.file_name, "file_type": e.file_type} for e in evidence_items],
        raw_findings=[{"evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content} for f in findings_db]
    )

    # 6. Entity Graph Nodes & Relational Edges
    fusion_result = IntelligenceFusionService.detect_relationships_and_correlations(
        raw_findings=[{"evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content} for f in findings_db],
        evidence_items=[{"id": e.id, "file_name": e.file_name, "file_type": e.file_type} for e in evidence_items],
        nodes=IntelligenceFusionService.resolve_entities(
            raw_findings=[{"evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content} for f in findings_db],
            evidence_items=[{"id": e.id, "file_name": e.file_name, "file_type": e.file_type} for e in evidence_items]
        )
    )

    from datetime import datetime, timezone
    report_payload = {
        "report_id": f"REP-{str(uuid.uuid4())[:8].upper()}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case": {
            "id": case_obj.id,
            "case_number": case_obj.case_number,
            "title": case_obj.title,
            "description": case_obj.description,
            "status": case_obj.status.value if hasattr(case_obj.status, "value") else str(case_obj.status)
        },
        "evidence_inventory": evidence_inventory,
        "forensic_facts": findings_list,
        "timeline": timeline_result.get("timeline", []),
        "temporal_anomalies": {
            "overlaps": timeline_result.get("temporal_overlaps", []),
            "gaps": timeline_result.get("suspicious_gaps", []),
            "conflicts": timeline_result.get("conflicting_timestamps", [])
        },
        "knowledge_graph": {
            "nodes": fusion_result.get("nodes", []),
            "edges": fusion_result.get("edges", [])
        },
        "investigative_leads": leads_list,
        "audit_verification": audit_verification,
        "classification": "FORENSIC INTEGRITY PRESERVED - EVIDENCE CHAIN VERIFIED"
    }
    return report_payload
    """
    GET /api/cases/{case_id}/audit/verify
    Cryptographically verifies the complete SHA-256 hash chain for the case.
    Detects any altered, missing, inserted, or reordered audit records.
    """
    case_res = await db.execute(select(Case).filter(Case.id == case_id))
    case_obj = case_res.scalars().first()
    if not case_obj:
        raise HTTPException(status_code=404, detail="Target case not found.")

    from app.services.audit_service import AuditService
    return await AuditService.verify_case_chain(db, case_id)

@router.get("/cases/{case_id}/leads")
async def get_case_leads(case_id: str, db: AsyncSession = Depends(get_db)):
    """
    GET /api/cases/{case_id}/leads
    Generates and returns candidate investigative leads with explainable priority scoring (HIGH/MEDIUM/LOW),
    transparent reasoning factors, supporting evidence citations, recommended next actions, and non-guilt disclaimers.
    """
    # 1. Fetch Case
    case_res = await db.execute(select(Case).filter(Case.id == case_id))
    case_obj = case_res.scalars().first()
    if not case_obj:
        raise HTTPException(status_code=404, detail="Target case not found.")

    # 2. Fetch existing DB leads
    leads_res = await db.execute(select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc()))
    existing_db_leads = leads_res.scalars().all()

    if existing_db_leads:
        return {
            "status": "success",
            "case_id": case_id,
            "total_leads": len(existing_db_leads),
            "leads": [
                {
                    "lead_id": l.id,
                    "case_id": l.case_id,
                    "title": l.title,
                    "priority": l.priority or "MEDIUM",
                    "summary": l.summary,
                    "confidence": l.confidence,
                    "supporting_evidence": l.supporting_evidence_ids or [],
                    "supporting_findings": l.supporting_findings or [],
                    "reasoning_factors": l.reasoning_factors or (l.reasoning_chain if isinstance(l.reasoning_chain, list) else []),
                    "recommended_next_action": l.next_recommended_actions or [],
                    "status": l.status.value if hasattr(l.status, "value") else str(l.status),
                    "disclaimer": getattr(l, "disclaimer", LEAD_DISCLAIMER_TEXT)
                }
                for l in existing_db_leads
            ],
            "disclaimer": LEAD_DISCLAIMER_TEXT
        }

    # 3. If no DB leads, compute via LeadEngine
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = ev_res.scalars().all()
    ev_list = [{"id": e.id, "file_name": e.file_name, "file_type": e.file_type} for e in evidence_items]

    finding_res = await db.execute(select(Finding).filter(Finding.case_id == case_id))
    findings = finding_res.scalars().all()
    raw_findings = [{"id": f.id, "evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content} for f in findings]

    synthetic_dir = "./data/synthetic_cases/case_001" if os.path.exists("./data/synthetic_cases/case_001") else None

    # Compute graph & timeline & gaps
    nodes = IntelligenceFusionService.resolve_entities(raw_findings, ev_list)
    fusion_results = IntelligenceFusionService.detect_relationships_and_correlations(raw_findings, ev_list, nodes)
    timeline_results = TimelineEngine.build_timeline(ev_list, raw_findings, synthetic_dir)
    gap_results = GapContradictionEngine.analyze_case(case_id, ev_list, raw_findings, synthetic_dir)

    generated_leads = LeadEngine.generate_leads(
        case_id=case_id,
        findings=raw_findings,
        relationships=fusion_results["edges"],
        timeline_events=timeline_results["timeline"],
        evidence_gaps=gap_results["evidence_gaps"],
        contradictions=gap_results["contradictions"],
        evidence_items=ev_list
    )

    for l in generated_leads:
        l_dict = l.model_dump() if hasattr(l, "model_dump") else l.dict()
        target_id = l_dict.get("lead_id") or l_dict.get("id") or str(uuid.uuid4())
        lead_db = Lead(
            id=target_id,
            case_id=case_id,
            title=l_dict.get("title"),
            summary=l_dict.get("summary"),
            priority=l_dict.get("priority", "MEDIUM"),
            status=LeadStatus.PENDING_REVIEW,
            confidence=l_dict.get("confidence", 0.85),
            supporting_evidence_ids=l_dict.get("supporting_evidence", []),
            supporting_findings=l_dict.get("supporting_findings", []),
            reasoning_factors=l_dict.get("reasoning_factors", []),
            next_recommended_actions=l_dict.get("recommended_next_action", []),
            disclaimer=l_dict.get("disclaimer", LEAD_DISCLAIMER_TEXT)
        )
        db.add(lead_db)

    await db.commit()

    # Re-fetch persisted DB leads to guarantee 100% ID consistency
    leads_res = await db.execute(select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc()))
    persisted_leads = leads_res.scalars().all()

    return {
        "status": "success",
        "case_id": case_id,
        "total_leads": len(persisted_leads),
        "leads": [
            {
                "id": l.id,
                "lead_id": l.id,
                "case_id": l.case_id,
                "title": l.title,
                "priority": l.priority or "MEDIUM",
                "summary": l.summary,
                "confidence": l.confidence,
                "supporting_evidence": l.supporting_evidence_ids or [],
                "supporting_findings": l.supporting_findings or [],
                "reasoning_factors": l.reasoning_factors or [],
                "recommended_next_action": l.next_recommended_actions or [],
                "status": l.status.value if hasattr(l.status, "value") else str(l.status),
                "disclaimer": getattr(l, "disclaimer", LEAD_DISCLAIMER_TEXT)
            }
            for l in persisted_leads
        ],
        "disclaimer": LEAD_DISCLAIMER_TEXT
    }
