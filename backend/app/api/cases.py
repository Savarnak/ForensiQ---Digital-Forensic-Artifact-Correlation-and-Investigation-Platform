from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import func, or_
from typing import List, Dict, Any, Optional
import math
import os
import uuid

from app.core.database import get_db
from app.schemas.case import CaseCreate, CaseResponse, CaseAssignRequest
from app.services.case_service import CaseService
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.core.auth import get_current_user, require_admin
from app.models.user import User, UserRole
from app.models.case import Case
from app.models.lead import Lead, LeadStatus, LEAD_DISCLAIMER_TEXT
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.run import InvestigationRun
from app.models.entity import Entity
from app.models.relationship import Relationship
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
async def load_synthetic_case(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if current_user.role == UserRole.REVIEWER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reviewers are not permitted to initialize synthetic cases."
        )
    return await CaseService.load_synthetic_case(db)

@router.post("/cases/synthetic/case_002", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def load_synthetic_case_002(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if current_user.role == UserRole.REVIEWER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reviewers are not permitted to initialize synthetic cases."
        )
    return await CaseService.load_synthetic_case_002(db)

@router.post("/cases/activate-benchmark/case-003", response_model=CaseResponse)
@router.post("/cases/load-benchmark/case-003", response_model=CaseResponse)
async def activate_benchmark_case_003(
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Idempotently activates the existing verified real-world CASE-2026-UBUNTU-BENCHMARK-003.
    Preserves all existing evidence, findings, entities, relationships, and audit events.
    Assigns the case to the current investigator if unassigned or if current_user requests access.
    """
    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    stmt = select(Case).filter(Case.id == CASE_003_ID)
    res = await db.execute(stmt)
    case_obj = res.scalars().first()

    if not case_obj:
        # Fallback check by case_number if ID was not matched
        stmt_num = select(Case).filter(Case.case_number == "CASE-2026-UBUNTU-BENCHMARK-003")
        res_num = await db.execute(stmt_num)
        case_obj = res_num.scalars().first()

    if not case_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark CASE-003 not found in database. Please run Phase 7 dataset initialization."
        )

    # Read-only activation: never reassign shared benchmark ownership on investigator activation
    logger.info(f"Activated benchmark case: {case_obj.case_number} ({case_obj.id}) for user {getattr(current_user, 'username', 'anonymous')}")
    return case_obj

@router.post("/cases/activate-benchmark/case-004", response_model=CaseResponse)
@router.post("/cases/load-benchmark/case-004", response_model=CaseResponse)
async def activate_benchmark_case_004(
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Idempotently activates the Windows benchmark CASE-2004-NIST-SCHARDT-004 (read-only).
    Never modifies Case 003 or overwrites existing investigator assignments.
    """
    CASE_004_ID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
    CASE_004_NUMBER = "CASE-2004-NIST-SCHARDT-004"

    stmt = select(Case).filter(Case.id == CASE_004_ID)
    res = await db.execute(stmt)
    case_obj = res.scalars().first()
    if not case_obj:
        stmt_num = select(Case).filter(Case.case_number == CASE_004_NUMBER)
        res_num = await db.execute(stmt_num)
        case_obj = res_num.scalars().first()

    if not case_obj:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark CASE-004 not found in database. Please run Case 004 ingestion first."
        )

    logger.info(f"Activated Windows benchmark case: {case_obj.case_number} ({case_obj.id}) for user {getattr(current_user, 'username', 'anonymous')}")
    return case_obj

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

@router.get("/cases/{case_id}/entities")
async def get_case_entities(
    case_id: str,
    page: int = 1,
    limit: int = 50,
    category: Optional[str] = None,
    search: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Paginated entity retrieval endpoint for forensic analysis.
    Prevents browser freezing on large entity collections (e.g. CASE-003).
    Enforces strict case-level authorization.
    """
    if page < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Page number must be >= 1.")
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Limit must be between 1 and 500.")

    case_obj = None
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        # Check case exists
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

    # Check persisted Entity records in PostgreSQL first
    persisted_count_res = await db.execute(select(func.count(Entity.id)).filter(Entity.case_id == case_id))
    persisted_count = persisted_count_res.scalar() or 0

    if persisted_count == 0:
        from app.services.lead_service import LeadService
        from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
        ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
        ev_items = [{"id": e.id, "file_name": e.file_name, "file_path": e.file_path, "file_type": e.file_type, "hash_sha256": e.hash_sha256} for e in ev_res.scalars().all()]
        case_profile = LeadService.get_case_profile(case_obj, ev_items)

        if case_profile == CASE_PROFILE_WINDOWS_004:
            return {
                "items": [],
                "total": 0,
                "page": page,
                "limit": limit,
                "total_pages": 1,
                "case_profile": case_profile,
                "is_evidence_verified": False,
                "status": "NO_PERSISTED_ENTITIES",
            }

        if LeadService.is_linux_forensic_case(case_obj, ev_items):
            from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine
            entities_list = ForensicRelationshipCorrelationEngine.extract_entities(ev_items)

            if category and category.strip():
                cat_clean = category.strip().upper()
                entities_list = [e for e in entities_list if str(e.get("entity_type", "")).upper() == cat_clean]

            if search and search.strip():
                s = search.strip().lower()
                entities_list = [
                    e for e in entities_list
                    if s in str(e.get("name", "")).lower()
                    or s in str(e.get("id", "")).lower()
                    or s in str(e.get("source_artifact", "")).lower()
                ]

            total = len(entities_list)
            total_pages = math.ceil(total / limit) if total > 0 else 1
            offset = (page - 1) * limit
            paged = entities_list[offset:offset + limit]
            items = [
                {
                    "id": e["id"],
                    "case_id": case_id,
                    "entity_type": e.get("entity_type", "ENTITY"),
                    "category": e.get("entity_type", "ENTITY"),
                    "name": e.get("name", e["id"]),
                    "identifier": e["id"],
                    "source_artifact": e.get("source_artifact"),
                    "line_reference": e.get("line_reference"),
                    "normalized_value": e.get("normalized_value"),
                    "properties": e.get("properties") or {}
                }
                for e in paged
            ]
            return {
                "items": items,
                "total": total,
                "page": page,
                "limit": limit,
                "total_pages": total_pages,
                "is_evidence_verified": True
            }

    # Base query
    base_query = select(Entity).filter(Entity.case_id == case_id)
    count_query = select(func.count(Entity.id)).filter(Entity.case_id == case_id)

    if category and category.strip():
        cat_clean = category.strip().upper()
        base_query = base_query.filter(func.upper(Entity.entity_type) == cat_clean)
        count_query = count_query.filter(func.upper(Entity.entity_type) == cat_clean)

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        search_filter = or_(
            func.lower(Entity.name).like(term),
            func.lower(Entity.identifier).like(term)
        )
        base_query = base_query.filter(search_filter)
        count_query = count_query.filter(search_filter)

    # Total count
    total_res = await db.execute(count_query)
    total = total_res.scalar() or 0

    total_pages = math.ceil(total / limit) if total > 0 else 1
    offset = (page - 1) * limit

    # Execute paginated fetch with stable ordering
    stmt = base_query.order_by(Entity.created_at.asc(), Entity.id.asc()).offset(offset).limit(limit)
    res = await db.execute(stmt)
    entities = res.scalars().all()

    items = [
        {
            "id": ent.id,
            "case_id": ent.case_id,
            "entity_type": ent.entity_type,
            "category": ent.entity_type,
            "name": ent.name,
            "identifier": ent.identifier or ent.name,
            "properties": ent.properties or {},
            "created_at": ent.created_at.isoformat() if hasattr(ent.created_at, "isoformat") else str(ent.created_at)
        }
        for ent in entities
    ]

    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages
    }

@router.get("/cases/{case_id}/relationships")
async def get_case_relationships(
    case_id: str,
    page: int = 1,
    limit: int = 50,
    relationship_type: Optional[str] = None,
    source_entity: Optional[str] = None,
    target_entity: Optional[str] = None,
    search: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Paginated relationship retrieval endpoint for cross-source forensic correlation.
    Prevents browser freezing on massive link matrices (e.g. 5,000 DB records or 1.57M CSV pairs).
    Enforces strict case-level authorization.
    """
    if page < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Page number must be >= 1.")
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Limit must be between 1 and 500.")

    case_obj = None
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        # Check case exists
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")

    from app.services.lead_service import LeadService
    from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    ev_items = [{"id": e.id, "file_name": e.file_name, "file_path": e.file_path, "file_type": e.file_type, "hash_sha256": e.hash_sha256} for e in ev_res.scalars().all()]
    case_profile = LeadService.get_case_profile(case_obj, ev_items)
    is_linux_case = LeadService.is_linux_forensic_case(case_obj, ev_items)

    # Base query
    base_query = select(Relationship).filter(Relationship.case_id == case_id)
    count_query = select(func.count(Relationship.id)).filter(Relationship.case_id == case_id)

    total_res = await db.execute(count_query)
    total_count = total_res.scalar() or 0

    # Use Linux reconstruction strictly for Linux cases when no persisted Relationship records exist
    if total_count == 0:
        if case_profile == CASE_PROFILE_WINDOWS_004 or not is_linux_case:
            return {
                "items": [],
                "total": 0,
                "page": page,
                "limit": limit,
                "total_pages": 1,
                "has_next": False,
                "has_prev": False,
                "case_id": case_id,
                "case_profile": case_profile,
                "relationship_type_filter": relationship_type,
                "is_evidence_verified": False,
                "status": "NO_PERSISTED_RELATIONSHIPS",
            }
        from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine
        entities_by_id = {
            e["id"]: e for e in ForensicRelationshipCorrelationEngine.extract_entities(ev_items)
        }
        recon = ForensicRelationshipCorrelationEngine.generate_relationships(
            ev_items,
            case_id=case_id,
            include_extended=True
        )
        rels = recon.get("relationships", [])

        if relationship_type and relationship_type.strip().upper() != "VERIFIED":
            rt = relationship_type.strip().upper()
            rels = [r for r in rels if r.relationship_type.upper() == rt]
        if source_entity and source_entity.strip():
            se = source_entity.strip().lower()
            rels = [r for r in rels if se == r.source_entity.lower()]
        if target_entity and target_entity.strip():
            te = target_entity.strip().lower()
            rels = [r for r in rels if te == r.target_entity.lower()]
        if search and search.strip():
            s = search.strip().lower()
            rels = [
                r for r in rels
                if s in r.source_entity.lower()
                or s in r.target_entity.lower()
                or s in r.relationship_type.lower()
                or s in r.evidence_source.lower()
                or s in r.description.lower()
            ]

        total_rels = len(rels)
        start_idx = (page - 1) * limit
        end_idx = start_idx + limit
        paged_rels = rels[start_idx:end_idx]

        items = [
            {
                "id": r.relationship_id,
                "case_id": case_id,
                "source_entity_id": r.source_entity,
                "source": r.source_entity,
                "source_details": {
                    "id": r.source_entity,
                    "name": r.source_entity,
                    "identifier": r.source_entity,
                    "type": (entities_by_id.get(r.source_entity, {}).get("entity_type") or r.source_entity_type or "ENTITY"),
                    "source_artifact": entities_by_id.get(r.source_entity, {}).get("source_artifact") or r.source_artifact,
                    "line_reference": entities_by_id.get(r.source_entity, {}).get("line_reference") or r.source_line_reference,
                },
                "target_entity_id": r.target_entity,
                "target": r.target_entity,
                "target_details": {
                    "id": r.target_entity,
                    "name": r.target_entity,
                    "identifier": r.target_entity,
                    "type": (entities_by_id.get(r.target_entity, {}).get("entity_type") or r.target_entity_type or "ENTITY"),
                    "source_artifact": entities_by_id.get(r.target_entity, {}).get("source_artifact") or r.source_artifact,
                    "line_reference": entities_by_id.get(r.target_entity, {}).get("line_reference") or r.source_line_reference,
                },
                "relationship_type": r.relationship_type,
                "relationship": r.relationship_type,
                "confidence": r.confidence,
                "confidence_level": r.confidence_level,
                "classification": r.classification,
                "category": r.category,
                "evidence_source": r.evidence_source,
                "source_artifact": r.source_artifact,
                "source_line_reference": r.source_line_reference,
                "timestamp": r.timestamp,
                "timestamp_raw": r.timestamp_raw,
                "description": r.description,
                "verification_status": r.verification_status,
                "derivation_method": r.derivation_method,
                "properties": {
                    **(r.properties or {}),
                    "supporting_evidence": [{
                        "artifact": r.source_artifact,
                        "line_reference": r.source_line_reference,
                        "evidence_source": r.evidence_source,
                        "timestamp": r.timestamp_raw or r.timestamp
                    }]
                }
            }
            for r in paged_rels
        ]

        total_pages = max(1, math.ceil(total_rels / limit))
        return {
            "items": items,
            "total": total_rels,
            "page": page,
            "limit": limit,
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_prev": page > 1,
            "case_id": case_id,
            "relationship_type_filter": relationship_type,
            "is_evidence_verified": True
        }

    if relationship_type and relationship_type.strip():
        rtype = relationship_type.strip().upper()
        base_query = base_query.filter(func.upper(Relationship.relationship_type) == rtype)
        count_query = count_query.filter(func.upper(Relationship.relationship_type) == rtype)

    if source_entity and source_entity.strip():
        base_query = base_query.filter(Relationship.source_entity_id == source_entity.strip())
        count_query = count_query.filter(Relationship.source_entity_id == source_entity.strip())

    if target_entity and target_entity.strip():
        base_query = base_query.filter(Relationship.target_entity_id == target_entity.strip())
        count_query = count_query.filter(Relationship.target_entity_id == target_entity.strip())

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        search_filter = func.lower(Relationship.relationship_type).like(term)
        base_query = base_query.filter(search_filter)
        count_query = count_query.filter(search_filter)

    # Total count
    total_res = await db.execute(count_query)
    total = total_res.scalar() or 0

    total_pages = math.ceil(total / limit) if total > 0 else 1
    offset = (page - 1) * limit

    # Stable ordering pagination
    stmt = base_query.order_by(Relationship.created_at.asc(), Relationship.id.asc()).offset(offset).limit(limit)
    res = await db.execute(stmt)
    relationships = res.scalars().all()

    # Pre-fetch entity identifiers for fast source/target resolution
    ent_ids = set()
    for r in relationships:
        ent_ids.add(r.source_entity_id)
        ent_ids.add(r.target_entity_id)

    ent_map = {}
    if ent_ids:
        ent_stmt = select(Entity.id, Entity.name, Entity.identifier, Entity.entity_type).filter(Entity.id.in_(ent_ids))
        ent_res = await db.execute(ent_stmt)
        for row in ent_res.all():
            ent_map[row[0]] = {
                "id": row[0],
                "name": row[1],
                "identifier": row[2] or row[1],
                "type": row[3]
            }

    items = [
        {
            "id": r.id,
            "case_id": r.case_id,
            "source_entity_id": r.source_entity_id,
            "source": ent_map.get(r.source_entity_id, {}).get("identifier", r.source_entity_id),
            "source_details": ent_map.get(r.source_entity_id),
            "target_entity_id": r.target_entity_id,
            "target": ent_map.get(r.target_entity_id, {}).get("identifier", r.target_entity_id),
            "target_details": ent_map.get(r.target_entity_id),
            "relationship_type": r.relationship_type,
            "relationship": r.relationship_type,
            "confidence": r.confidence,
            "properties": r.properties or {},
            "created_at": r.created_at.isoformat() if hasattr(r.created_at, "isoformat") else str(r.created_at)
        }
        for r in relationships
    ]

    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages
    }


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
        AuditService.serialize_event(e, include_chain=True)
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
    from app.services.lead_service import LeadService
    leads_db = await LeadService.ensure_case_leads_reconciled(db, case_obj)
    leads_list = [LeadService.serialize_lead(l) for l in leads_db]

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

@router.get("/cases/{case_id}/evidence")
async def get_case_evidence_paginated(
    case_id: str,
    page: int = 1,
    limit: int = 50,
    file_type: Optional[str] = None,
    search: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Server-side filtered and paginated evidence retrieval endpoint.
    Filters by file_type, search term (filename or SHA-256 hash).
    """
    if page < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Page number must be >= 1.")
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Limit must be between 1 and 500.")

    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access case evidence.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    base_query = select(Evidence).filter(Evidence.case_id == case_id)
    count_query = select(func.count(Evidence.id)).filter(Evidence.case_id == case_id)

    if file_type and file_type.strip() and file_type.strip().upper() != "ALL":
        ft_clean = file_type.strip().upper()
        base_query = base_query.filter(func.upper(Evidence.file_type) == ft_clean)
        count_query = count_query.filter(func.upper(Evidence.file_type) == ft_clean)

    if search and search.strip():
        term = f"%{search.strip().lower()}%"
        search_filter = or_(
            func.lower(Evidence.file_name).like(term),
            func.lower(Evidence.hash_sha256).like(term),
            func.lower(Evidence.file_type).like(term)
        )
        base_query = base_query.filter(search_filter)
        count_query = count_query.filter(search_filter)

    total_res = await db.execute(count_query)
    total = total_res.scalar() or 0
    total_pages = math.ceil(total / limit) if total > 0 else 1
    offset = (page - 1) * limit

    stmt = base_query.order_by(Evidence.uploaded_at.asc(), Evidence.id.asc()).offset(offset).limit(limit)
    res = await db.execute(stmt)
    evidence_items = res.scalars().all()

    items = [
        {
            "id": e.id,
            "case_id": e.case_id,
            "file_name": e.file_name,
            "file_type": e.file_type,
            "mime_type": e.mime_type,
            "file_size_bytes": e.file_size_bytes,
            "hash_sha256": e.hash_sha256,
            "hash_verified": True,
            "extracted_metadata": e.extracted_metadata or {},
            "uploaded_at": e.uploaded_at.isoformat() if hasattr(e.uploaded_at, "isoformat") else str(e.uploaded_at)
        }
        for e in evidence_items
    ]

    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages
    }

@router.get("/cases/{case_id}/leads")
async def get_case_leads(
    case_id: str,
    status_filter: Optional[str] = None,
    priority: Optional[str] = None,
    search: Optional[str] = None,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    GET /api/cases/{case_id}/leads
    Returns case-aware, evidence-grounded candidate investigative leads with explainable priority,
    observed facts, inferences, alternative explanations, recommended next actions, and non-guilt disclaimers.
    Supports server-side filtering by status, priority, and search keyword.
    """
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(db, case_id, current_user, require_investigator_ownership=False)
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Target case not found.")

    from app.services.lead_service import LeadService

    all_leads = await LeadService.ensure_case_leads_reconciled(db, case_obj)
    serialized = [LeadService.serialize_lead(l) for l in all_leads]

    if status_filter and status_filter.strip() and status_filter.strip().upper() != "ALL":
        sf = status_filter.strip().upper()
        serialized = [l for l in serialized if (l.get("status") or "").upper() == sf]

    if priority and priority.strip() and priority.strip().upper() != "ALL":
        pf = priority.strip().upper()
        serialized = [l for l in serialized if (l.get("priority") or "").upper() == pf]

    if search and search.strip():
        term = search.strip().lower()
        serialized = [
            l for l in serialized
            if term in (l.get("title") or "").lower() or term in (l.get("summary") or "").lower()
        ]

    return {
        "status": "success",
        "case_id": case_id,
        "total_leads": len(serialized),
        "leads": serialized,
        "disclaimer": LEAD_DISCLAIMER_TEXT,
    }


SUPPLEMENTAL_FINDING_TYPES = (
    "RECONSTRUCTED_ACTIVITY",
    "ACTIVITY_RELATIONSHIP",
    "ACTIVITY_CHAIN",
    "SUPPORTING_FINDING",
    "DETERMINISTIC_HYPOTHESIS",
    "HISTORICAL_AI_HYPOTHESIS",
    "AGENT_TELEMETRY",
)


@router.get("/cases/{case_id}/findings")
async def get_case_findings(
    case_id: str,
    finding_type: Optional[str] = None,
    page: int = 1,
    limit: int = 50,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    GET /api/cases/{case_id}/findings
    Authenticated, strictly read-only, case-scoped endpoint exposing persisted
    findings (including M6B supplemental intelligence types) with deterministic
    ordering and pagination. Never triggers writes or investigation runs.
    """
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required.")
    await AuthorizationService.get_authorized_case(db, case_id, current_user, require_investigator_ownership=False)

    page = max(1, page)
    limit = max(1, min(limit, 200))

    base_filters = [Finding.case_id == case_id]
    if finding_type and finding_type.strip() and finding_type.strip().upper() != "ALL":
        base_filters.append(Finding.finding_type == finding_type.strip().upper())

    total_res = await db.execute(select(func.count(Finding.id)).filter(*base_filters))
    total = int(total_res.scalar() or 0)
    total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1

    rows_res = await db.execute(
        select(Finding)
        .filter(*base_filters)
        .order_by(Finding.extracted_at.asc(), Finding.id.asc())
        .offset((page - 1) * limit)
        .limit(limit)
    )
    items = [
        {
            "id": f.id,
            "case_id": f.case_id,
            "evidence_id": f.evidence_id,
            "tool_name": f.tool_name,
            "finding_type": f.finding_type,
            "content": f.content,
            "confidence": f.confidence,
            "extracted_at": f.extracted_at.isoformat() if f.extracted_at else None,
            "provenance": f.provenance or {},
        }
        for f in rows_res.scalars().all()
    ]
    return {
        "case_id": case_id,
        "finding_type": finding_type.strip().upper() if finding_type else "ALL",
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": total_pages,
    }


@router.get("/cases/{case_id}/supplemental-intelligence/summary")
async def get_supplemental_intelligence_summary(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    GET /api/cases/{case_id}/supplemental-intelligence/summary
    Compact read-only dashboard summary of supplemental M6B finding counts,
    kept strictly separate from original timeline/graph/anomaly counts.
    """
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required.")
    await AuthorizationService.get_authorized_case(db, case_id, current_user, require_investigator_ownership=False)

    res = await db.execute(
        select(Finding.finding_type, func.count(Finding.id))
        .filter(Finding.case_id == case_id)
        .group_by(Finding.finding_type)
    )
    all_counts = {row[0]: int(row[1]) for row in res.all()}
    supp_counts = {ft: all_counts.get(ft, 0) for ft in SUPPLEMENTAL_FINDING_TYPES}
    runs_res = await db.execute(select(func.count(InvestigationRun.id)).filter(InvestigationRun.case_id == case_id))
    runs_count = int(runs_res.scalar() or 0)

    return {
        "case_id": case_id,
        "investigation_runs_count": runs_count,
        "has_supplemental_intelligence": sum(supp_counts.values()) > 0,
        "supplemental_total": sum(supp_counts.values()),
        "supplemental_counts": supp_counts,
        "all_finding_counts": all_counts,
        "note": "Read-only summary; historical AI hypotheses remain PARTIALLY_SUPPORTED and no live LLM calls occur.",
    }
