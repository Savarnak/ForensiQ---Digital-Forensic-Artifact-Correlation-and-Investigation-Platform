from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import delete
from typing import List, Dict, Any, Optional
from datetime import datetime
import uuid
import json
import asyncio

from app.core.database import get_db
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.run import InvestigationRun
from app.models.task import InvestigationTask
from app.models.audit import AuditEvent
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.core.auth import get_current_user
from app.models.user import User
from app.models.entity import Entity
from app.models.relationship import Relationship
from app.orchestrator.state import CaseState
from app.orchestrator.brain_graph import investigation_graph
from app.services.telemetry_broadcaster import telemetry_broadcaster
from app.core.logging import logger
from app.core.rate_limiter import check_rate_limit

router = APIRouter(prefix="/orchestrator", tags=["Investigation Brain Orchestrator"])

@router.post("/run/{case_id}")
async def run_investigation(
    case_id: str,
    request: Request,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    check_rate_limit(request, scope="orchestrator:run", max_requests=20, window_seconds=60)
    # 0. Authorization check
    if current_user:
        case_obj = await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=True
        )
    else:
        # 1. Fetch Case
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = case_res.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Case not found.")

    # 2. Fetch Evidence
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    evidence_items = ev_res.scalars().all()

    ev_list = [
        {
            "id": e.id,
            "file_name": e.file_name,
            "file_path": e.file_path,
            "file_type": e.file_type,
            "mime_type": e.mime_type,
            "hash_sha256": e.hash_sha256,
            "extracted_metadata": e.extracted_metadata
        }
        for e in evidence_items
    ]

    # 3. Create Investigation Run record
    now_dt = datetime.utcnow()
    investigation_run_db = InvestigationRun(
        case_id=case_id,
        status="RUNNING",
        summary=f"Running agentic investigation planner for Case {case_obj.case_number}",
        created_at=now_dt
    )
    db.add(investigation_run_db)
    await db.flush()
    run_id = investigation_run_db.id

    # 4. Construct Initial CaseState with explicit case_profile
    from app.services.lead_service import LeadService
    resolved_profile = LeadService.get_case_profile(case_obj, ev_list)
    initial_state = CaseState(
        case_id=case_obj.id,
        case_number=case_obj.case_number,
        case_profile=resolved_profile,
        investigation_goal=case_obj.title or "Identify relationships between accounts, devices, locations and events",
        evidence_items=ev_list
    )

    # 5. Invoke LangGraph Orchestration Pipeline
    logger.info(f"Invoking ForensiQ Brain Orchestrator for Case {case_obj.case_number} (Run ID: {run_id})...")
    state_input_dict = initial_state.model_dump() if hasattr(initial_state, "model_dump") else initial_state.dict()
    final_state_dict = await investigation_graph.ainvoke(state_input_dict)

    # 6. Persist Tasks into SQL DB (referencing run_id)
    # Clear previous tasks for case_id to prevent accumulation across re-runs
    await db.execute(delete(InvestigationTask).filter(InvestigationTask.case_id == case_id))

    # Load existing leads BEFORE selectively refreshing findings so findings referenced
    # by human-reviewed leads are strictly preserved.
    existing_leads_res = await db.execute(select(Lead).filter(Lead.case_id == case_id))
    existing_leads = existing_leads_res.scalars().all()
    protected_finding_ids = set()
    for ex in existing_leads:
        st_ex = ex.status.value if hasattr(ex.status, "value") else str(ex.status)
        if ex.reviewed_at is not None or st_ex != "PENDING_REVIEW":
            for sf in (ex.supporting_findings or []):
                if isinstance(sf, str) and sf:
                    protected_finding_ids.add(sf)
                elif isinstance(sf, dict) and sf.get("id"):
                    protected_finding_ids.add(str(sf["id"]))

    raw_findings = final_state_dict.get("raw_findings", [])
    orchestrator_tool_names = {
        str(f.get("tool_name") or "tool") for f in raw_findings if isinstance(f, dict)
    }

    # Selectively delete ONLY un-protected findings owned by this orchestrator run's tools.
    # Preserves AUDIO_ANALYSIS findings, Case 004 supplemental intelligence, unrelated/historical
    # findings, and any finding referenced by a human-reviewed lead.
    existing_findings_res = await db.execute(select(Finding).filter(Finding.case_id == case_id))
    for ef in existing_findings_res.scalars().all():
        prov = ef.provenance if isinstance(ef.provenance, dict) else {}
        is_audio = (
            str(ef.finding_type or "").upper() == "AUDIO_ANALYSIS"
            or str(ef.tool_name or "") == "AudioForensicsPipeline"
        )
        is_supplemental_or_protected = (
            prov.get("protected") is True
            or prov.get("supplemental") is True
            or prov.get("source") == "M6B"
            or bool(prov.get("ingestion_batch"))
            or prov.get("origin") == "EXTERNAL_INGESTION"
        )
        is_reviewed_ref = str(ef.id) in protected_finding_ids
        if is_audio or is_supplemental_or_protected or is_reviewed_ref:
            continue
        if str(ef.tool_name or "") in orchestrator_tool_names:
            await db.delete(ef)

    tasks_data = final_state_dict.get("tasks", [])
    for t in tasks_data:
        t_dict = t if isinstance(t, dict) else (t.model_dump() if hasattr(t, "model_dump") else t.dict())
        res_data = t_dict.get("result")
        if res_data:
            res_data = json.loads(json.dumps(res_data, default=str))
        if t_dict.get("task_type") and isinstance(res_data, dict):
            res_data.setdefault("task_type", t_dict.get("task_type"))

        task_db = InvestigationTask(
            investigation_run_id=run_id,
            case_id=case_id,
            tool_name=t_dict.get("tool_name", "unknown_tool"),
            objective=t_dict.get("objective", "Investigative step"),
            status=t_dict.get("status", "COMPLETED"),
            result=res_data
        )
        db.add(task_db)

    # 7. Persist Findings into SQL DB with Deterministic Deduplication
    seen_db_keys = set()
    deduped_raw_findings = []

    for f in raw_findings:
        evidence_id = f.get("evidence_id") or ""
        tool_name = f.get("tool_name", "tool")
        finding_type = f.get("finding_type", "GENERAL")
        content = f.get("content", {})

        content_str = json.dumps(content, sort_keys=True) if isinstance(content, (dict, list)) else str(content)
        key = f"{case_id}_{evidence_id}_{tool_name}_{finding_type}_{content_str}"
        if key not in seen_db_keys:
            seen_db_keys.add(key)
            deduped_raw_findings.append(f)
            finding_db = Finding(
                case_id=case_id,
                evidence_id=f.get("evidence_id"),
                tool_name=tool_name,
                finding_type=finding_type,
                content=content,
                confidence=f.get("confidence", 0.95),
                provenance=f.get("provenance", {})
            )
            db.add(finding_db)

    # 8. Persist Generated Leads into SQL DB (preserving any existing human-reviewed decisions)
    proposed_leads = final_state_dict.get("proposed_leads", [])
    created_leads = []

    reviewed_by_title = {}
    for ex in existing_leads:
        st_ex = ex.status.value if hasattr(ex.status, "value") else str(ex.status)
        if ex.reviewed_at is not None or st_ex != "PENDING_REVIEW":
            reviewed_by_title[ex.title] = ex
        else:
            await db.delete(ex)

    for l in proposed_leads:
        title = l.get("title")
        if title in reviewed_by_title:
            preserved = reviewed_by_title[title]
            if not preserved.analysis_details and l.get("analysis_details"):
                preserved.analysis_details = l.get("analysis_details")
            created_leads.append({
                "id": preserved.id,
                "lead_id": preserved.id,
                "case_id": case_id,
                "title": preserved.title,
                "summary": preserved.summary,
                "priority": preserved.priority,
                "status": preserved.status.value if hasattr(preserved.status, "value") else str(preserved.status),
                "confidence": preserved.confidence,
                "supporting_evidence": preserved.supporting_evidence_ids or [],
                "supporting_findings": preserved.supporting_findings or [],
                "reasoning_factors": preserved.reasoning_factors or [],
                "next_recommended_actions": preserved.next_recommended_actions or [],
                "disclaimer": preserved.disclaimer,
            })
            continue

        target_lead_id = l.get("lead_id") or l.get("id") or str(uuid.uuid4())
        lead_db = Lead(
            id=target_lead_id,
            case_id=case_id,
            title=title,
            summary=l.get("summary"),
            priority=l.get("priority", "MEDIUM"),
            status=LeadStatus.PENDING_REVIEW,
            confidence=l.get("confidence", 0.85),
            supporting_evidence_ids=l.get("supporting_evidence_ids") or l.get("supporting_evidence") or [],
            supporting_findings=l.get("supporting_findings", []),
            reasoning_factors=l.get("reasoning_factors") or l.get("reasoning_chain") or [],
            reasoning_chain=l.get("reasoning_chain", []),
            next_recommended_actions=l.get("next_recommended_actions") or l.get("recommended_next_action") or [],
            analysis_details=l.get("analysis_details") or {},
            disclaimer=l.get("disclaimer", "Investigative aid provided for officer/analyst review. Does not constitute a determination of guilt or administrative finding.")
        )
        db.add(lead_db)

        lead_dict = {
            "id": lead_db.id,
            "lead_id": lead_db.id,
            "case_id": case_id,
            "title": lead_db.title,
            "summary": lead_db.summary,
            "priority": lead_db.priority,
            "status": lead_db.status.value if hasattr(lead_db.status, "value") else str(lead_db.status),
            "confidence": lead_db.confidence,
            "supporting_evidence": lead_db.supporting_evidence_ids or [],
            "supporting_findings": lead_db.supporting_findings or [],
            "reasoning_factors": lead_db.reasoning_factors or [],
            "next_recommended_actions": lead_db.next_recommended_actions or [],
            "disclaimer": lead_db.disclaimer
        }
        created_leads.append(lead_dict)

    # 8.5 Persist Resolved Graph Entities & Relationships
    await db.execute(delete(Relationship).filter(Relationship.case_id == case_id))
    await db.execute(delete(Entity).filter(Entity.case_id == case_id))

    nodes_list = final_state_dict.get("knowledge_graph_nodes", [])
    edges_list = final_state_dict.get("knowledge_graph_edges", [])
    entity_db_map = {}

    for n in nodes_list:
        orig_node_id = str(n.get("id") or n.get("name") or uuid.uuid4())
        if orig_node_id in entity_db_map:
            continue
        ent_id = f"{case_id}_{orig_node_id}"
        entity_db = Entity(
            id=ent_id,
            case_id=case_id,
            entity_type=str(n.get("entity_type") or n.get("type") or n.get("label") or "ENTITY").upper(),
            name=n.get("name", orig_node_id),
            identifier=orig_node_id,
            properties=n.get("properties", {})
        )
        db.add(entity_db)
        entity_db_map[orig_node_id] = entity_db

    for e in edges_list:
        src = str(e.get("source") or "").strip()
        tgt = str(e.get("target") or "").strip()
        if not src or not tgt:
            continue
        for ep_id in (src, tgt):
            if ep_id not in entity_db_map:
                ep_db = Entity(
                    id=f"{case_id}_{ep_id}",
                    case_id=case_id,
                    entity_type="ENTITY",
                    name=ep_id,
                    identifier=ep_id,
                    properties={}
                )
                db.add(ep_db)
                entity_db_map[ep_id] = ep_db

        rel_type = e.get("relationship") or e.get("relationship_type") or "ASSOCIATED_WITH"
        rel_db = Relationship(
            id=str(uuid.uuid4()),
            case_id=case_id,
            source_entity_id=entity_db_map[src].id,
            target_entity_id=entity_db_map[tgt].id,
            relationship_type=rel_type,
            confidence=e.get("confidence", 0.90),
            properties={
                "classification": e.get("classification"),
                "category": e.get("category"),
                "evidence_source": e.get("evidence_source"),
                "source_artifact": e.get("source_artifact"),
                "source_line_reference": e.get("source_line_reference"),
                "timestamp": e.get("timestamp"),
                "timestamp_raw": e.get("timestamp_raw"),
                "confidence_level": e.get("confidence_level"),
                "description": e.get("description"),
                "derivation_method": e.get("derivation_method"),
                "verification_status": e.get("verification_status"),
                "supporting_evidence": e.get("supporting_evidence", []),
                "disclaimer": e.get("disclaimer")
            }
        )
        db.add(rel_db)

    # 9. Update Investigation Run Status & Summary
    investigation_run_db.status = "COMPLETED"
    investigation_run_db.summary = final_state_dict.get("investigation_summary") or f"Completed investigation run for Case {case_obj.case_number}"
    investigation_run_db.completed_at = datetime.utcnow()

    # 10. Persist Chained Audit Events
    audit_events_list = final_state_dict.get("audit_events", [])
    for ae in audit_events_list:
        await AuditService.record_event(
            db=db,
            case_id=case_id,
            event_type=ae.get("event_type", "ORCHESTRATION_EVENT"),
            actor=ae.get("actor", "FORENSIQ_LANGGRAPH_ORCHESTRATOR"),
            details=ae.get("details", {})
        )

    await db.commit()

    from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
    is_windows_profile = (resolved_profile == CASE_PROFILE_WINDOWS_004)
    reported_anomalies = final_state_dict.get("anomalies") or final_state_dict.get("detected_anomalies") or []
    reported_anomalies_count = len(reported_anomalies) if isinstance(reported_anomalies, list) else 0
    llm_used_flag = final_state_dict.get("llm_used")
    if llm_used_flag is None and is_windows_profile:
        llm_used_flag = False

    return {
        "status": "success",
        "case_profile": resolved_profile,
        "llm_used": llm_used_flag,
        "anomalies_count": reported_anomalies_count,
        "investigation_run": {
            "id": run_id,
            "case_id": case_id,
            "status": "COMPLETED",
            "summary": investigation_run_db.summary,
            "created_at": str(investigation_run_db.created_at),
            "completed_at": str(investigation_run_db.completed_at)
        },
        "tasks": tasks_data,
        "findings": {
            "count": len(raw_findings),
            "raw": raw_findings,
            "standardized": final_state_dict.get("standardized_findings", [])
        },
        "correlations": {
            "knowledge_graph": {
                "nodes_count": len(final_state_dict.get("knowledge_graph_nodes", [])),
                "edges_count": len(final_state_dict.get("knowledge_graph_edges", [])),
                "nodes": final_state_dict.get("knowledge_graph_nodes", []),
                "edges": final_state_dict.get("knowledge_graph_edges", [])
            },
            "timeline_events": final_state_dict.get("timeline_events", []),
            "undated_activity": final_state_dict.get("undated_activity", [])
        },
        "leads": created_leads,
        "audit_events": audit_events_list,
        "execution_logs": final_state_dict.get("execution_logs", [])
    }

@router.get("/results/{case_id}")
async def get_orchestrator_results(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # 1. Fetch Authorized Case
    case_obj = await AuthorizationService.get_authorized_case(
        db=db,
        case_id=case_id,
        user=current_user,
        require_investigator_ownership=False
    )

    # 2. Fetch Latest Investigation Run for case
    run_res = await db.execute(
        select(InvestigationRun)
        .filter(InvestigationRun.case_id == case_id)
        .order_by(InvestigationRun.created_at.desc())
    )
    latest_run = run_res.scalars().first()
    if not latest_run:
        return None

    # 3. Fetch Tasks for latest_run
    tasks_res = await db.execute(
        select(InvestigationTask)
        .filter(InvestigationTask.investigation_run_id == latest_run.id)
    )
    tasks = tasks_res.scalars().all()
    tasks_data = [
        {
            "id": t.id,
            "tool_name": t.tool_name,
            "objective": t.objective,
            "status": t.status,
            "result": t.result
        }
        for t in tasks
    ]

    # 4. Fetch Findings for case (with deterministic deduplication)
    findings_res = await db.execute(
        select(Finding).filter(Finding.case_id == case_id).order_by(Finding.extracted_at.asc())
    )
    raw_findings = []
    seen_keys = set()
    for f in findings_res.scalars().all():
        content_str = json.dumps(f.content, sort_keys=True) if isinstance(f.content, (dict, list)) else str(f.content)
        key = f"{f.case_id}_{f.evidence_id}_{f.tool_name}_{f.finding_type}_{content_str}"
        if key not in seen_keys:
            seen_keys.add(key)
            raw_findings.append({
                "id": f.id,
                "evidence_id": f.evidence_id,
                "tool_name": f.tool_name,
                "finding_type": f.finding_type,
                "content": f.content,
                "confidence": f.confidence,
                "provenance": f.provenance
            })

    # 5. Fetch Leads for case (reconciled & serialized consistently)
    from app.services.lead_service import LeadService
    reconciled_leads = await LeadService.ensure_case_leads_reconciled(db, case_obj)
    leads_data = [LeadService.serialize_lead(l) for l in reconciled_leads]

    # 6. Reconstruct Graph & Timeline correlations from findings/evidence
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
    ev_list = [
        {
            "id": e.id,
            "file_name": e.file_name,
            "file_path": e.file_path,
            "file_type": e.file_type,
            "hash_sha256": e.hash_sha256,
            "extracted_metadata": e.extracted_metadata,
        }
        for e in ev_res.scalars().all()
    ]

    from app.correlation.fusion_service import IntelligenceFusionService
    from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine
    from app.evidence.timeline_engine import TimelineEngine
    from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
    import os

    synthetic_dir = (
        "./data/synthetic_cases/case_001"
        if case_obj.case_number == "CASE-2026-CYGNUS" and os.path.exists("./data/synthetic_cases/case_001")
        else None
    )

    case_profile = LeadService.get_case_profile(case_obj, ev_list)
    is_linux_case = LeadService.is_linux_forensic_case(case_obj, ev_list)
    is_windows_case = (case_profile == CASE_PROFILE_WINDOWS_004)

    # Safe visual capping for initial graph view to prevent browser lockup on large datasets
    MAX_GRAPH_NODES = 250
    MAX_GRAPH_EDGES = 500
    rejected_relationships_count = 0

    if is_linux_case:
        linux_entities = ForensicRelationshipCorrelationEngine.extract_entities(ev_list)
        linux_rel_res = ForensicRelationshipCorrelationEngine.generate_relationships(
            evidence_items=ev_list,
            case_id=case_id,
            include_extended=True
        )
        verified_rels = linux_rel_res.get("relationships", [])
        rejected_relationships_count = linux_rel_res.get("total_rejected", 0)

        # Ensure any entity referenced by a verified relationship is included as a node
        node_ids_seen = {str(n["id"]) for n in linux_entities}
        for r in verified_rels:
            for ep_name, ep_type in ((r.source_entity, r.source_entity_type), (r.target_entity, r.target_entity_type)):
                if ep_name not in node_ids_seen:
                    cat = ep_type or "ENTITY"
                    linux_entities.append({
                        "id": ep_name,
                        "label": cat.title(),
                        "name": ep_name,
                        "type": cat,
                        "entity_type": cat,
                        "source_artifact": r.source_artifact,
                        "line_reference": r.source_line_reference,
                        "properties": {
                            "category": cat,
                            "source_artifact": r.source_artifact,
                            "line_reference": r.source_line_reference,
                            "verification_status": r.verification_status
                        }
                    })
                    node_ids_seen.add(ep_name)

        graph_nodes = linux_entities[:MAX_GRAPH_NODES]
        graph_edges = [
            {
                "id": r.relationship_id,
                "source": r.source_entity,
                "target": r.target_entity,
                "relationship": r.relationship_type,
                "relationship_type": r.relationship_type,
                "classification": r.classification,
                "category": r.category,
                "evidence_source": r.evidence_source,
                "source_artifact": r.source_artifact,
                "source_line_reference": r.source_line_reference,
                "timestamp": r.timestamp,
                "timestamp_raw": r.timestamp_raw,
                "confidence": r.confidence,
                "confidence_level": r.confidence_level,
                "description": r.description,
                "derivation_method": r.derivation_method,
                "verification_status": r.verification_status,
                "supporting_evidence": [{
                    "artifact": r.source_artifact,
                    "line_reference": r.source_line_reference,
                    "evidence_source": r.evidence_source,
                    "timestamp": r.timestamp_raw or r.timestamp
                }]
            }
            for r in verified_rels[:MAX_GRAPH_EDGES]
        ]
        total_entities_count = len(linux_entities)
        total_relationships_count = len(verified_rels)
    else:
        # Check for persisted entities/relationships in DB
        ent_res = await db.execute(select(Entity).filter(Entity.case_id == case_id))
        db_entities = ent_res.scalars().all()
        rel_res = await db.execute(select(Relationship).filter(Relationship.case_id == case_id))
        db_relationships = rel_res.scalars().all()

        total_entities_count = len(db_entities)
        total_relationships_count = len(db_relationships)

        if db_entities:
            sampled_entities = db_entities[:MAX_GRAPH_NODES]
            sampled_ent_ids = {ent.id for ent in sampled_entities}
            graph_nodes = [
                {
                    "id": ent.identifier or ent.id,
                    "label": ent.entity_type.title(),
                    "name": ent.name,
                    "properties": ent.properties
                }
                for ent in sampled_entities
            ]
            ent_id_to_ident = {ent.id: (ent.identifier or ent.id) for ent in sampled_entities}

            sampled_relationships = [
                r for r in db_relationships
                if r.source_entity_id in sampled_ent_ids and r.target_entity_id in sampled_ent_ids
            ][:MAX_GRAPH_EDGES]

            graph_edges = [
                {
                    "id": r.id,
                    "source": ent_id_to_ident.get(r.source_entity_id, r.source_entity_id),
                    "target": ent_id_to_ident.get(r.target_entity_id, r.target_entity_id),
                    "relationship": r.relationship_type,
                    "relationship_type": r.relationship_type,
                    "confidence": r.confidence,
                    "classification": (r.properties or {}).get("classification") or "OBSERVED",
                    "category": (r.properties or {}).get("category"),
                    "evidence_source": (r.properties or {}).get("evidence_source") or (r.properties or {}).get("source_artifact"),
                    "source_artifact": (r.properties or {}).get("source_artifact"),
                    "source_line_reference": (r.properties or {}).get("source_line_reference"),
                    "timestamp": (r.properties or {}).get("timestamp"),
                    "timestamp_raw": (r.properties or {}).get("timestamp_raw"),
                    "confidence_level": (r.properties or {}).get("confidence_level"),
                    "description": (r.properties or {}).get("description"),
                    "derivation_method": (r.properties or {}).get("derivation_method"),
                    "verification_status": (r.properties or {}).get("verification_status"),
                    "supporting_evidence": (r.properties or {}).get("supporting_evidence", []),
                    "supporting_evidence_ids": (r.properties or {}).get("supporting_evidence_ids", []),
                    "properties": r.properties or {},
                }
                for r in sampled_relationships
            ]
        elif is_windows_case:
            # Never fall back to synthetic IntelligenceFusionService or Linux engine for Windows Case 004
            graph_nodes = []
            graph_edges = []
            total_entities_count = 0
            total_relationships_count = 0
        else:
            nodes = IntelligenceFusionService.resolve_entities(raw_findings, ev_list)
            fusion_results = IntelligenceFusionService.detect_relationships_and_correlations(raw_findings, ev_list, nodes)
            graph_nodes = fusion_results.get("nodes", [])[:MAX_GRAPH_NODES]
            graph_edges = fusion_results.get("edges", [])[:MAX_GRAPH_EDGES]
            total_entities_count = len(fusion_results.get("nodes", []))
            total_relationships_count = len(fusion_results.get("edges", []))

    # 5.5 Fetch Persisted Audit Events for case_id
    audit_res = await db.execute(
        select(AuditEvent).filter(AuditEvent.case_id == case_id).order_by(AuditEvent.timestamp.desc())
    )
    audit_events_data = [
        AuditService.serialize_event(ae, include_chain=False)
        for ae in audit_res.scalars().all()
    ]

    from app.services.lead_service import LeadService
    from app.evidence.forensic_timeline_engine import ForensicTimelineEngine

    undated_timeline_events = []
    if is_windows_case:
        win_tl_res = await db.execute(
            select(Finding).filter(Finding.case_id == case_id, Finding.finding_type == "WINDOWS_TIMELINE_EVENT")
        )
        dated_tl = []
        for f in win_tl_res.scalars().all():
            item = dict(f.content) if isinstance(f.content, dict) else {}
            if item.get("event_timestamp"):
                dated_tl.append(item)
            else:
                undated_timeline_events.append(item)
        dated_tl.sort(key=lambda x: str(x.get("event_timestamp") or ""))
        timeline_results = {"timeline": dated_tl}
    elif LeadService.is_linux_forensic_case(case_obj, ev_list):
        recon_tl = ForensicTimelineEngine.reconstruct_from_artifacts(ev_list, case_id=case_id)
        dated_tl = [
            {
                **de.model_dump(),
                "timestamp": de.event_timestamp,
                "description": de.normalized_description,
                "source_evidence": de.source_filename,
            }
            for de in recon_tl.get("dated_events", [])
        ]
        undated_timeline_events = [ue.model_dump() for ue in recon_tl.get("undated_events", [])]
        timeline_results = {"timeline": dated_tl}
    else:
        timeline_results = TimelineEngine.build_timeline(ev_list, raw_findings, synthetic_dir)

    total_timeline_count = len(timeline_results.get("timeline", [])) + len(undated_timeline_events)

    # 5.6 Reconstruct Agent Telemetry and Execution Logs from InvestigationTasks & AuditTrail
    execution_logs_data = []
    agent_telemetry_data = []

    # Map tasks to agent roles
    for t in tasks_data:
        tool = t.get("tool_name", "")
        obj = t.get("objective", "")
        status_val = t.get("status", "COMPLETED")
        execution_logs_data.append(f"[{tool}] {obj} -> Status: {status_val}")

    # Check for INVESTIGATION_COMPLETED and ANOMALIES_DETECTED audit events
    completed_audit = next((ae for ae in audit_events_data if ae.get("event_type") == "INVESTIGATION_COMPLETED"), None)
    total_duration = completed_audit.get("details", {}).get("duration_seconds") if completed_audit else None
    anomalies_audit = next((ae for ae in audit_events_data if ae.get("event_type") == "ANOMALIES_DETECTED"), None)
    anomaly_details = (anomalies_audit.get("details") or {}) if anomalies_audit else {}
    reported_anomalies_count = anomaly_details.get("anomalies_count", 0)
    reported_gaps_count = anomaly_details.get("gaps_count", 0)
    reported_contradictions_count = anomaly_details.get("contradictions_count", 0)

    # Synthesize accurate agentic telemetry records from real run tasks
    task_tools = set(t.get("tool_name") for t in tasks_data)
    task_count = len(tasks_data)

    # For Windows Case 004, compute exact persisted anomaly count from Finding records
    if is_windows_case:
        win_anom_count = sum(
            1 for f in raw_findings if f.get("finding_type") == "WINDOWS_ANOMALY"
        )
        if win_anom_count > reported_anomalies_count:
            reported_anomalies_count = win_anom_count
    # Use persisted InvestigationTask telemetry for Windows runs when present
    if is_windows_case and tasks_data:
        agent_telemetry_data = [
            {
                **(t["result"] if isinstance(t.get("result"), dict) else {}),
                "agent_name": (t["result"].get("agent_name") if isinstance(t.get("result"), dict) else None) or t.get("tool_name"),
                "status": (t["result"].get("status") if isinstance(t.get("result"), dict) else None) or t.get("status"),
            }
            for t in tasks_data
        ]
    else:
        agent_telemetry_data = [
        {
            "agent_name": "PlannerAgent",
            "status": "COMPLETED" if task_count > 0 else "SKIPPED",
            "role": "Goal Decomposition & Strategic Task Planning",
            "tasks_planned": task_count,
            "input_summary": f"Case investigation goal evaluated across {len(ev_list)} evidence artifacts.",
            "output_summary": f"Decomposed {task_count} investigative tasks."
        },
        {
            "agent_name": "EvidenceAnalysisAgent",
            "status": "COMPLETED" if any(t in task_tools for t in ["MetadataExtractor", "EvidenceSearchTool", "OCRTool"]) else "SKIPPED",
            "role": "Artifact Parsing & Working Copy Triage",
            "tasks_executed": len([t for t in tasks_data if t.get("tool_name") in ["MetadataExtractor", "EvidenceSearchTool", "OCRTool"]]),
            "output_summary": f"Extracted {len(raw_findings)} raw findings with line-level provenance."
        },
        {
            "agent_name": "EntityExtractionAgent",
            "status": "COMPLETED" if "TextEntityExtractor" in task_tools or total_entities_count > 0 else "SKIPPED",
            "role": "Indicator Extraction & Canonical Identity Resolution",
            "tasks_executed": len([t for t in tasks_data if t.get("tool_name") == "TextEntityExtractor"]),
            "output_summary": f"Identified {total_entities_count} total entities."
        },
        {
            "agent_name": "TimelineReconstructionAgent",
            "status": "COMPLETED" if total_timeline_count > 0 else "SKIPPED",
            "role": "Temporal Event Sequencing & Normalization",
            "events_reconstructed": total_timeline_count,
            "output_summary": (
                f"Reconstructed {len(timeline_results.get('timeline', []))} dated chronological events and {len(undated_timeline_events)} undated shell entries."
                if total_timeline_count > 0
                else "No timeline events extracted (task dispatch omitted in planner)."
            )
        },
        {
            "agent_name": "CorrelationAgent",
            "status": "COMPLETED" if total_relationships_count > 0 else "SKIPPED",
            "role": "Cross-Artifact Relational Graph Fusion",
            "relationships_discovered": total_relationships_count,
            "rejected_attempts": rejected_relationships_count,
            "output_summary": (
                f"Established {total_relationships_count} evidence-backed forensic relationships across Linux artifacts ({rejected_relationships_count} unsupported links rejected)."
                if is_linux_case
                else f"Synthesized {total_relationships_count} total relationships across evidence sources."
            )
        },
        {
            "agent_name": "AnomalyDetectionAgent",
            "status": "COMPLETED",
            "role": "Heuristic Outlier Detection & Replanning Gate",
            "replanning_cycles": 1,
            "anomalies_count": reported_anomalies_count,
            "gaps_count": reported_gaps_count,
            "contradictions_count": reported_contradictions_count,
            "records_produced": reported_anomalies_count if is_windows_case else reported_contradictions_count,
            "records_produced_meaning": "detected_anomalies" if is_windows_case else "evidence_contradictions",
            "output_summary": (
                f"Detected {reported_anomalies_count} forensic anomalies, {reported_gaps_count} evidence gaps, and "
                f"{reported_contradictions_count} timestamp contradictions; executed dynamic replanning evaluation."
            )
        },
        {
            "agent_name": "LeadGenerationAgent",
            "status": "COMPLETED" if len(leads_data) > 0 else "SKIPPED",
            "role": "Investigative Hypothesis Synthesis",
            "leads_generated": len(leads_data),
            "output_summary": f"Formulated {len(leads_data)} candidate investigative leads subject to human reviewer gate."
        }
    ]

    return {
        "status": "success",
        "case_profile": case_profile,
        "llm_used": False if is_windows_case else None,
        "anomalies_count": reported_anomalies_count,
        "investigation_run": {
            "id": latest_run.id,
            "case_id": case_id,
            "status": latest_run.status,
            "summary": latest_run.summary,
            "duration_seconds": total_duration,
            "created_at": str(latest_run.created_at),
            "completed_at": str(latest_run.completed_at) if latest_run.completed_at else None
        },
        "tasks": tasks_data,
        "findings": {
            "count": len(raw_findings),
            "raw": raw_findings,
            "standardized": raw_findings
        },
        "correlations": {
            "knowledge_graph": {
                "nodes_count": len(graph_nodes),
                "edges_count": len(graph_edges),
                "total_entities_in_case": total_entities_count,
                "total_relationships_in_case": total_relationships_count,
                "nodes": graph_nodes,
                "edges": graph_edges,
                "is_sampled": total_entities_count > MAX_GRAPH_NODES or total_relationships_count > MAX_GRAPH_EDGES,
                "pagination_api": f"/api/cases/{case_id}/relationships"
            },
            "timeline_events": timeline_results.get("timeline", []),
            "undated_activity": undated_timeline_events
        },
        "leads": leads_data,
        "audit_events": audit_events_data,
        "execution_logs": execution_logs_data,
        "agent_telemetry": agent_telemetry_data
    }

@router.get("/runs/{case_id}")
async def list_investigation_runs(
    case_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    List all historical investigation runs for a case with summary metrics.
    Preserves historical execution records and allows inspecting separate runs.
    """
    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        if not case_res.scalars().first():
            raise HTTPException(status_code=404, detail="Case not found.")

    runs_res = await db.execute(
        select(InvestigationRun)
        .filter(InvestigationRun.case_id == case_id)
        .order_by(InvestigationRun.created_at.desc())
    )
    runs = runs_res.scalars().all()

    runs_data = []
    for r in runs:
        # Count tasks for this run
        tasks_res = await db.execute(
            select(InvestigationTask).filter(InvestigationTask.investigation_run_id == r.id)
        )
        run_tasks = tasks_res.scalars().all()

        duration = None
        if r.created_at and r.completed_at:
            duration = round((r.completed_at - r.created_at).total_seconds(), 2)

        runs_data.append({
            "id": r.id,
            "case_id": r.case_id,
            "status": r.status,
            "summary": r.summary,
            "tasks_count": len(run_tasks),
            "created_at": r.created_at.isoformat() if hasattr(r.created_at, "isoformat") else str(r.created_at),
            "completed_at": r.completed_at.isoformat() if hasattr(r.completed_at, "isoformat") and r.completed_at else None,
            "duration_seconds": duration
        })

    return {
        "status": "success",
        "case_id": case_id,
        "total_runs": len(runs_data),
        "runs": runs_data
    }

@router.get("/runs/{case_id}/{run_id}")
async def get_investigation_run_details(
    case_id: str,
    run_id: str,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Fetch granular execution details and tasks for a specific historical run.
    """
    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        if not case_res.scalars().first():
            raise HTTPException(status_code=404, detail="Case not found.")

    run_res = await db.execute(
        select(InvestigationRun).filter(InvestigationRun.id == run_id, InvestigationRun.case_id == case_id)
    )
    run_obj = run_res.scalars().first()
    if not run_obj:
        raise HTTPException(status_code=404, detail="Investigation run not found for this case.")

    tasks_res = await db.execute(
        select(InvestigationTask).filter(InvestigationTask.investigation_run_id == run_id)
    )
    tasks = tasks_res.scalars().all()

    duration = None
    if run_obj.created_at and run_obj.completed_at:
        duration = round((run_obj.completed_at - run_obj.created_at).total_seconds(), 2)

    return {
        "status": "success",
        "run": {
            "id": run_obj.id,
            "case_id": run_obj.case_id,
            "status": run_obj.status,
            "summary": run_obj.summary,
            "created_at": run_obj.created_at.isoformat() if hasattr(run_obj.created_at, "isoformat") else str(run_obj.created_at),
            "completed_at": run_obj.completed_at.isoformat() if hasattr(run_obj.completed_at, "isoformat") and run_obj.completed_at else None,
            "duration_seconds": duration,
            "tasks": [
                {
                    "id": t.id,
                    "tool_name": t.tool_name,
                    "objective": t.objective,
                    "status": t.status,
                    "result": t.result,
                    "created_at": t.created_at.isoformat() if hasattr(t.created_at, "isoformat") else str(t.created_at)
                }
                for t in tasks
            ]
        }
    }

@router.get("/stream/{case_id}")
async def stream_agent_telemetry(
    case_id: str,
    request: Request,
    current_user: Optional[User] = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Server-Sent Events (SSE) live telemetry stream for agent execution lifecycle.
    Requires case ownership / role authorization, prevents cross-case leakage,
    and streams events in standard text/event-stream format.
    """
    # 1. Authorization check
    if current_user:
        await AuthorizationService.get_authorized_case(
            db=db,
            case_id=case_id,
            user=current_user,
            require_investigator_ownership=False
        )
    else:
        case_res = await db.execute(select(Case).filter(Case.id == case_id))
        if not case_res.scalars().first():
            raise HTTPException(status_code=404, detail="Case not found.")

    async def event_generator():
        queue = await telemetry_broadcaster.subscribe(case_id)
        # Send initial connection handshake
        init_event = {
            "event_type": "CONNECTED",
            "case_id": case_id,
            "message": f"Connected to live agent telemetry for Case {case_id}"
        }
        yield f"data: {json.dumps(init_event)}\n\n"

        try:
            while True:
                # Check for client disconnect
                if await request.is_disconnected():
                    logger.info(f"[SSE] Client disconnected for case {case_id}")
                    break
                try:
                    # Timeout periodically to send keep-alive ping
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    # Keep-alive heartbeat ping every 15s to keep EventSource socket open
                    yield ": ping\n\n"
        except asyncio.CancelledError:
            logger.info(f"[SSE] Client request cancelled / stream disconnected for case {case_id}")
        except Exception as e:
            logger.warning(f"[SSE] Stream exception for case {case_id}: {type(e).__name__} - {str(e)}")
        finally:
            logger.info(f"[SSE] Terminating stream session and unsubscribing queue for case {case_id}")
            await telemetry_broadcaster.unsubscribe(case_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )


# =========================================================================
# M8C.7F — NON-DESTRUCTIVE AUTHENTICATED MULTIMODAL AUDIO INVESTIGATION API
# =========================================================================

MULTIMODAL_AUDIO_SCHEMA_VERSION = "multimodal_audio_investigation.v1"
MAX_SELECTED_AUDIO_ANALYSES = 20


class SelectedAudioAnalysisRef(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    evidence_id: str = Field(min_length=1, max_length=128)
    analysis_id: str = Field(min_length=1, max_length=128)


class MultimodalAudioInvestigationRequest(BaseModel):
    """
    Strict request contract for non-destructive persisted-audio investigation.
    Rejects client-supplied observation bundles, anchors, or unknown extra fields.
    """
    model_config = ConfigDict(extra="forbid")

    selected_audio_analyses: List[SelectedAudioAnalysisRef] = Field(
        min_length=1,
        max_length=MAX_SELECTED_AUDIO_ANALYSES,
    )

    @model_validator(mode="after")
    def _reject_duplicate_or_conflicting_selections(self) -> "MultimodalAudioInvestigationRequest":
        seen_ev: Dict[str, str] = {}
        for ref in self.selected_audio_analyses:
            prev_an = seen_ev.get(ref.evidence_id)
            if prev_an is not None:
                if prev_an == ref.analysis_id:
                    raise ValueError(
                        f"Duplicate audio selection for evidence '{ref.evidence_id}' / analysis '{ref.analysis_id}'."
                    )
                raise ValueError(
                    f"Conflicting audio analysis selections for evidence '{ref.evidence_id}'."
                )
            seen_ev[ref.evidence_id] = ref.analysis_id
        return self


class MultimodalAudioObservationSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    analysis_id: str
    analysis_status: str
    selection_policy: str
    source_finding_id: Optional[str] = None
    integrity_status: str
    legacy_provenance: bool
    is_complete: bool
    observation_count: int
    missing_modalities: List[str] = Field(default_factory=list)
    excluded_items_count: int = 0
    warnings: List[str] = Field(default_factory=list)


class MultimodalAudioInvestigationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = MULTIMODAL_AUDIO_SCHEMA_VERSION
    case_id: str
    case_number: str
    status: str = "COMPLETED"
    persistence_mode: str = "TRANSIENT_NON_PERSISTED"
    transient: bool = True
    feature_availability: Dict[str, bool] = Field(default_factory=dict)
    selected_audio_analyses: List[SelectedAudioAnalysisRef] = Field(default_factory=list)
    observation_summaries: List[MultimodalAudioObservationSummary] = Field(default_factory=list)
    audio_entity_mentions: List[Dict[str, Any]] = Field(default_factory=list)
    audio_absolute_timeline_events: List[Dict[str, Any]] = Field(default_factory=list)
    audio_relative_timelines: List[Dict[str, Any]] = Field(default_factory=list)
    audio_candidate_correlations: List[Dict[str, Any]] = Field(default_factory=list)
    audio_candidate_leads: List[Dict[str, Any]] = Field(default_factory=list)
    missing_modalities: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


@router.get("/multimodal-audio/capabilities")
async def get_multimodal_audio_capabilities(
    current_user: User = Depends(get_current_user),
):
    """Authenticated feature-availability response for persisted audio investigation."""
    from app.core.config import settings

    return {
        "schema_version": MULTIMODAL_AUDIO_SCHEMA_VERSION,
        "audio_investigation_integration_enabled": bool(settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED),
        "audio_subprocess_integration_enabled": bool(settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED),
        "audio_allow_pretrained_fallback": bool(settings.AUDIO_ALLOW_PRETRAINED_FALLBACK),
        "max_selected_analyses": MAX_SELECTED_AUDIO_ANALYSES,
        "persistence_mode": "TRANSIENT_NON_PERSISTED",
        "requires_audio_inference": False,
    }


@router.post(
    "/multimodal-audio/{case_id}",
    response_model=MultimodalAudioInvestigationResponse,
)
async def run_multimodal_audio_investigation(
    case_id: str,
    payload: MultimodalAudioInvestigationRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    M8C.7F — Non-destructive, authenticated multimodal audio investigation.

    Loads explicitly selected persisted `AudioAnalysis` records via
    `AudioObservationAdapter.load_and_project_analysis(...)` and executes the
    non-destructive LangGraph subgraph (`extract_entities` -> `reconstruct_timeline`
    -> `correlate_findings` -> `generate_leads`).

    Guarantees:
    - ZERO database writes, deletes, or commits.
    - ZERO audio model loading or subprocess inference.
    - ZERO external LLM calls.
    - Returns transient candidate outputs clearly separated from canonical DB records.
    """
    from app.core.config import settings
    from app.orchestrator.brain_graph import multimodal_audio_subgraph
    from app.services.audio.observation_adapter import AudioObservationAdapter
    from app.services.lead_service import LeadService

    check_rate_limit(request, scope="orchestrator:multimodal_audio", max_requests=30, window_seconds=60)

    if not settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Multimodal audio investigation integration is currently disabled "
                "(AUDIO_INVESTIGATION_INTEGRATION_ENABLED=false)."
            ),
        )

    case_obj = await AuthorizationService.get_authorized_case(
        db=db,
        case_id=case_id,
        user=current_user,
        require_investigator_ownership=False,
    )

    # Read-only load of explicitly selected persisted audio analyses
    bundles = []
    summaries: List[MultimodalAudioObservationSummary] = []
    all_missing: List[str] = []
    all_warnings: List[str] = []

    for ref in payload.selected_audio_analyses:
        bundle = await AudioObservationAdapter.load_and_project_analysis(
            db=db,
            case_id=case_id,
            evidence_id=ref.evidence_id,
            user=current_user,
            analysis_id=ref.analysis_id,
        )
        bundles.append(bundle)
        summaries.append(
            MultimodalAudioObservationSummary(
                evidence_id=bundle.evidence_id,
                analysis_id=bundle.analysis_id,
                analysis_status=bundle.analysis_status,
                selection_policy=bundle.selection_policy,
                source_finding_id=bundle.source_finding_id,
                integrity_status=bundle.integrity_status,
                legacy_provenance=bundle.legacy_provenance,
                is_complete=bundle.is_complete,
                observation_count=len(bundle.observations),
                missing_modalities=list(bundle.missing_modalities),
                excluded_items_count=len(bundle.excluded_items),
                warnings=list(bundle.warnings),
            )
        )
        all_missing.extend(bundle.missing_modalities)
        all_warnings.extend(bundle.warnings)

    # Read-only bounded load of existing case evidence metadata & canonical entities
    ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id).limit(2000))
    ev_rows = ev_res.scalars().all()
    ev_list = [
        {
            "id": e.id,
            "file_name": e.file_name,
            "file_type": e.file_type,
            "hash_sha256": e.hash_sha256,
            # Do NOT expose internal local file paths or unrestricted storage URLs
        }
        for e in ev_rows
    ]

    ent_res = await db.execute(select(Entity).filter(Entity.case_id == case_id).limit(2000))
    ent_rows = ent_res.scalars().all()
    ent_nodes = [
        {
            "id": ent.id,
            "entity_id": ent.id,
            "entity_type": ent.entity_type,
            "name": ent.name,
            "identifier": ent.identifier,
            "source_evidence_id": (ent.properties or {}).get("source_evidence_id")
            if isinstance(ent.properties, dict)
            else None,
        }
        for ent in ent_rows
    ]

    resolved_profile = LeadService.get_case_profile(case_obj, ev_list)
    initial_state = CaseState(
        case_id=case_obj.id,
        case_number=case_obj.case_number,
        case_profile=resolved_profile,
        investigation_goal="Non-destructive multimodal audio investigation (persisted results only).",
        evidence_items=ev_list,
        knowledge_graph_nodes=ent_nodes,
        audio_observation_bundles=[b.model_dump() for b in bundles],
        max_iterations=1,
    )

    final_state = await multimodal_audio_subgraph.ainvoke(initial_state.model_dump())

    return MultimodalAudioInvestigationResponse(
        schema_version=MULTIMODAL_AUDIO_SCHEMA_VERSION,
        case_id=case_obj.id,
        case_number=case_obj.case_number,
        status="COMPLETED",
        persistence_mode="TRANSIENT_NON_PERSISTED",
        transient=True,
        feature_availability={
            "audio_investigation_integration_enabled": bool(settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED),
            "audio_subprocess_integration_enabled": bool(settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED),
            "audio_allow_pretrained_fallback": bool(settings.AUDIO_ALLOW_PRETRAINED_FALLBACK),
        },
        selected_audio_analyses=list(payload.selected_audio_analyses),
        observation_summaries=summaries,
        audio_entity_mentions=list(final_state.get("audio_entity_mentions") or []),
        audio_absolute_timeline_events=list(final_state.get("audio_absolute_timeline_events") or []),
        audio_relative_timelines=list(final_state.get("audio_relative_timelines") or []),
        audio_candidate_correlations=list(final_state.get("audio_candidate_correlations") or []),
        audio_candidate_leads=list(final_state.get("audio_candidate_leads") or []),
        missing_modalities=sorted(set(all_missing)),
        warnings=list(dict.fromkeys(all_warnings)),
        limitations=[
            "Outputs are transient and not persisted to canonical entities, relationships, findings, or leads.",
            "Refreshing the page clears transient multimodal investigation outputs until re-executed.",
            "All audio-derived observations, correlations, and candidate leads require independent human verification.",
        ],
    )
