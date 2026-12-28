"""
Unified Case-Aware Lead Generation, Reconciliation & Serialization Service.

Ensures:
1. Linux / CASE-003 cases synthesize leads strictly from actual Linux forensic artifacts
   via ForensicLeadSynthesisEngine (no synthetic CDR, geotag, or unrelated content).
2. Stale unreviewed legacy synthetic leads on Linux cases are safely replaced once
   without deleting or overwriting any existing human-review decisions.
3. Lead regeneration is idempotent with deterministic IDs (no duplicate DB records).
4. Synthetic non-Linux cases (e.g., CASE-2026-CYGNUS) continue working cleanly.
"""
from typing import List, Dict, Any, Optional
import os
import uuid
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.case import Case
from app.models.lead import Lead, LeadStatus, LEAD_DISCLAIMER_TEXT
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.evidence.forensic_lead_engine import ForensicLeadSynthesisEngine
from app.evidence.lead_engine import LeadEngine
from app.evidence.timeline_engine import TimelineEngine
from app.evidence.gap_contradiction_engine import GapContradictionEngine
from app.correlation.fusion_service import IntelligenceFusionService
from app.core.logging import logger


CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"

LINUX_ARTIFACT_NAMES = {
    "auth.log",
    "syslog",
    ".bash_history",
    "bash_history",
    "bash_history.txt",
    "passwd",
    "group",
    "hosts",
    "resolv.conf",
    "bodyfile.txt",
    "status",
    "dpkg_status",
    "kern.log",
    "secure",
}

SYNTHETIC_MOBILE_NAMES = {
    "chats.json",
    "calls.csv",
    "gps.csv",
    "social_messages.json",
    "devices.json",
}

SYNTHETIC_MOBILE_TYPES = {"CHAT_LOG", "CALL_LOG", "CDR", "GPS_LOG", "SOCIAL_MESSAGE"}


class LeadService:
    @staticmethod
    def get_case_profile(
        case_obj: Optional[Case],
        evidence_items: List[Dict[str, Any]],
    ) -> str:
        """Resolves explicit case profile without silently routing Windows cases into Linux."""
        from app.parsers.dispatcher import resolve_case_profile

        return resolve_case_profile(
            case_id=getattr(case_obj, "id", None) if case_obj is not None else None,
            case_number=getattr(case_obj, "case_number", None) if case_obj is not None else None,
            explicit_profile=getattr(case_obj, "case_profile", None) if case_obj is not None else None,
            evidence_items=evidence_items,
        )

    @staticmethod
    def is_linux_forensic_case(
        case_obj: Optional[Case],
        evidence_items: List[Dict[str, Any]],
    ) -> bool:
        """Determines whether a case represents a Linux forensic dataset."""
        from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004

        if LeadService.get_case_profile(case_obj, evidence_items) == CASE_PROFILE_WINDOWS_004:
            return False

        if case_obj is not None:
            if (
                str(getattr(case_obj, "id", "")) == CASE_003_UUID
                or getattr(case_obj, "case_number", "") == CASE_003_NUMBER
            ):
                return True

        fnames = {str(e.get("file_name") or "").lower() for e in evidence_items}
        ftypes = {str(e.get("file_type") or "").upper() for e in evidence_items}

        has_mobile_or_chat = bool(fnames & SYNTHETIC_MOBILE_NAMES) or bool(ftypes & SYNTHETIC_MOBILE_TYPES)
        if has_mobile_or_chat:
            return False

        has_linux_artifacts = bool(fnames & LINUX_ARTIFACT_NAMES)
        return has_linux_artifacts

    @staticmethod
    def is_stale_legacy_synthetic_lead(lead_obj: Lead) -> bool:
        """
        Identifies unreviewed legacy synthetic placeholder leads that should be
        replaced on Linux / CASE-003 investigations. Never flags human-reviewed leads.
        """
        st = lead_obj.status.value if hasattr(lead_obj.status, "value") else str(lead_obj.status)
        if lead_obj.reviewed_at is not None or st != "PENDING_REVIEW":
            return False

        title = (lead_obj.title or "").strip()
        summary = (lead_obj.summary or "").lower()
        actions_text = " ".join(str(a) for a in (lead_obj.next_recommended_actions or [])).lower()

        return (
            title == "Cross-Source Evidence Correlation & Handle Linkage"
            or "device geotags" in summary
            or "cell tower cdr" in actions_text
            or "argus dashboard" in actions_text
        )

    @classmethod
    def synthesize_grounded_payloads(
        cls,
        case_id: str,
        case_number: str,
        evidence_items: List[Dict[str, Any]],
        raw_findings: Optional[List[Dict[str, Any]]] = None,
        case_obj: Optional[Case] = None,
    ) -> List[Dict[str, Any]]:
        """Generates normalized lead payloads appropriate to the case evidence."""
        if not evidence_items:
            return []

        from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
        if cls.get_case_profile(case_obj, evidence_items) == CASE_PROFILE_WINDOWS_004:
            # Never fall back to Linux or synthetic LeadEngine for Windows Case 004
            return []

        if cls.is_linux_forensic_case(case_obj, evidence_items):
            synth_res = ForensicLeadSynthesisEngine.synthesize_leads(
                evidence_items=evidence_items,
                case_id=case_id,
            )
            payloads: List[Dict[str, Any]] = []
            for sl in synth_res.get("leads", []):
                lead_key = (sl.properties or {}).get("lead_key") or sl.lead_id
                payloads.append({
                    "lead_id": sl.lead_id,
                    "lead_key": lead_key,
                    "title": sl.lead_title,
                    "summary": sl.plain_english_summary,
                    "priority": sl.priority or "MEDIUM",
                    "confidence": sl.confidence,
                    "supporting_evidence_ids": sl.evidence_references,
                    "supporting_findings": sl.supporting_observations,
                    "reasoning_factors": sl.directly_established_facts,
                    "reasoning_chain": sl.inferences,
                    "next_recommended_actions": sl.recommended_investigative_actions,
                    "disclaimer": sl.disclaimer or LEAD_DISCLAIMER_TEXT,
                    "analysis_details": {
                        "lead_key": lead_key,
                        "engine": "ForensicLeadSynthesisEngine",
                        "confidence_level": getattr(sl, "confidence_level", "MODERATE"),
                        "confidence_methodology": getattr(sl, "confidence_methodology", None),
                        "investigative_hypothesis": sl.investigative_hypothesis,
                        "directly_established_facts": sl.directly_established_facts,
                        "inferences": sl.inferences,
                        "unknowns_and_limitations": sl.unknowns_and_limitations,
                        "alternative_explanations": sl.alternative_explanations,
                        "exact_source_line_references": sl.exact_source_line_references,
                        "priority_rationale": sl.priority_rationale,
                        "confidence_rationale": sl.confidence_rationale,
                    },
                })
            return payloads

        # Synthetic / general non-Linux case fallback
        findings_list = raw_findings or []
        synthetic_dir = (
            "./data/synthetic_cases/case_001"
            if case_number == "CASE-2026-CYGNUS" and os.path.exists("./data/synthetic_cases/case_001")
            else None
        )

        nodes = IntelligenceFusionService.resolve_entities(findings_list, evidence_items)
        fusion_results = IntelligenceFusionService.detect_relationships_and_correlations(
            findings_list, evidence_items, nodes
        )
        timeline_results = TimelineEngine.build_timeline(evidence_items, findings_list, synthetic_dir)
        gap_results = GapContradictionEngine.analyze_case(case_id, evidence_items, findings_list, synthetic_dir)

        generated = LeadEngine.generate_leads(
            case_id=case_id,
            findings=findings_list,
            relationships=fusion_results.get("edges", []),
            timeline_events=timeline_results.get("timeline", []),
            evidence_gaps=gap_results.get("evidence_gaps", []),
            contradictions=gap_results.get("contradictions", []),
            evidence_items=evidence_items,
        )

        payloads = []
        for l in generated:
            l_dict = l.model_dump() if hasattr(l, "model_dump") else l.dict()
            tid = l_dict.get("lead_id") or l_dict.get("id") or f"LEAD-{uuid.uuid4().hex[:8].upper()}"
            factors = l_dict.get("reasoning_factors", [])
            payloads.append({
                "lead_id": tid,
                "lead_key": tid,
                "title": l_dict.get("title"),
                "summary": l_dict.get("summary"),
                "priority": l_dict.get("priority", "MEDIUM"),
                "confidence": l_dict.get("confidence", 0.85),
                "supporting_evidence_ids": l_dict.get("supporting_evidence", []),
                "supporting_findings": l_dict.get("supporting_findings", []),
                "reasoning_factors": factors,
                "reasoning_chain": [],
                "next_recommended_actions": l_dict.get("recommended_next_action", []),
                "disclaimer": l_dict.get("disclaimer", LEAD_DISCLAIMER_TEXT),
                "analysis_details": {
                    "lead_key": tid,
                    "engine": "LeadEngine",
                    "directly_established_facts": factors,
                    "inferences": [],
                    "unknowns_and_limitations": [],
                    "alternative_explanations": [],
                    "exact_source_line_references": [],
                },
            })
        return payloads

    @classmethod
    async def ensure_case_leads_reconciled(
        cls,
        db: AsyncSession,
        case_obj: Case,
    ) -> List[Lead]:
        """
        Safely retrieves and reconciles persisted DB leads for a case.
        - On Linux/CASE-003 cases, replaces stale unreviewed legacy synthetic leads
          with evidence-grounded Linux leads while preserving any human-reviewed leads
          and preventing duplicate rows.
        - On non-Linux cases, leaves existing leads untouched and only generates if empty.
        """
        case_id = case_obj.id

        leads_res = await db.execute(
            select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc())
        )
        existing_leads: List[Lead] = list(leads_res.scalars().all())

        ev_res = await db.execute(select(Evidence).filter(Evidence.case_id == case_id))
        ev_rows = ev_res.scalars().all()
        ev_list = [
            {
                "id": e.id,
                "file_name": e.file_name,
                "file_path": e.file_path,
                "file_type": e.file_type,
                "hash_sha256": e.hash_sha256,
            }
            for e in ev_rows
        ]

        is_linux = cls.is_linux_forensic_case(case_obj, ev_list)

        if is_linux:
            stale_leads = [l for l in existing_leads if cls.is_stale_legacy_synthetic_lead(l)]
            valid_existing = [l for l in existing_leads if not cls.is_stale_legacy_synthetic_lead(l)]

            # Check if grounded leads already exist and match current qualitative methodology
            needs_refresh = any(
                not isinstance(l.analysis_details, dict)
                or l.analysis_details.get("engine") != "ForensicLeadSynthesisEngine"
                or not l.analysis_details.get("confidence_level")
                for l in valid_existing
            )

            if stale_leads or not valid_existing or needs_refresh:
                synthesized = cls.synthesize_grounded_payloads(
                    case_id=case_id,
                    case_number=case_obj.case_number,
                    evidence_items=ev_list,
                    case_obj=case_obj,
                )

                changed = False
                for stale in stale_leads:
                    await db.delete(stale)
                    changed = True

                # Index remaining valid leads for idempotent upsert
                by_id = {l.id: l for l in valid_existing}
                by_key = {
                    l.analysis_details.get("lead_key"): l
                    for l in valid_existing
                    if isinstance(l.analysis_details, dict) and l.analysis_details.get("lead_key")
                }
                by_title = {l.title: l for l in valid_existing}

                for item in synthesized:
                    match = (
                        by_id.get(item["lead_id"])
                        or by_key.get(item["lead_key"])
                        or by_title.get(item["title"])
                    )
                    if match:
                        st = match.status.value if hasattr(match.status, "value") else str(match.status)
                        is_reviewed = match.reviewed_at is not None or st != "PENDING_REVIEW"
                        if is_reviewed:
                            # Preserve human review decisions; only backfill missing analysis_details
                            if not match.analysis_details:
                                match.analysis_details = item["analysis_details"]
                                changed = True
                        else:
                            match.title = item["title"]
                            match.summary = item["summary"]
                            match.priority = item["priority"]
                            match.confidence = item["confidence"]
                            match.supporting_evidence_ids = item["supporting_evidence_ids"]
                            match.supporting_findings = item["supporting_findings"]
                            match.reasoning_factors = item["reasoning_factors"]
                            match.reasoning_chain = item["reasoning_chain"]
                            match.next_recommended_actions = item["next_recommended_actions"]
                            match.analysis_details = item["analysis_details"]
                            match.disclaimer = item["disclaimer"]
                            changed = True
                    else:
                        new_lead = Lead(
                            id=item["lead_id"],
                            case_id=case_id,
                            title=item["title"],
                            summary=item["summary"],
                            priority=item["priority"],
                            status=LeadStatus.PENDING_REVIEW,
                            confidence=item["confidence"],
                            supporting_evidence_ids=item["supporting_evidence_ids"],
                            supporting_findings=item["supporting_findings"],
                            reasoning_factors=item["reasoning_factors"],
                            reasoning_chain=item["reasoning_chain"],
                            next_recommended_actions=item["next_recommended_actions"],
                            analysis_details=item["analysis_details"],
                            disclaimer=item["disclaimer"],
                        )
                        db.add(new_lead)
                        changed = True

                if changed:
                    await db.commit()
                    refreshed = await db.execute(
                        select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc())
                    )
                    existing_leads = list(refreshed.scalars().all())

            priority_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
            existing_leads.sort(key=lambda l: (priority_rank.get((l.priority or "MEDIUM").upper(), 9), l.title or ""))
            return existing_leads

        # Non-Linux cases: keep existing DB leads untouched; never run synthetic LeadEngine on Windows Case 004
        from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004
        if existing_leads:
            return existing_leads

        if cls.get_case_profile(case_obj, ev_list) == CASE_PROFILE_WINDOWS_004:
            return []

        if not ev_list:
            return []

        finding_res = await db.execute(select(Finding).filter(Finding.case_id == case_id))
        raw_findings = [
            {"id": f.id, "evidence_id": f.evidence_id, "tool_name": f.tool_name, "content": f.content}
            for f in finding_res.scalars().all()
        ]
        synthesized = cls.synthesize_grounded_payloads(
            case_id=case_id,
            case_number=case_obj.case_number,
            evidence_items=ev_list,
            raw_findings=raw_findings,
            case_obj=case_obj,
        )
        if not synthesized:
            return []

        for item in synthesized:
            lead_db = Lead(
                id=item["lead_id"],
                case_id=case_id,
                title=item["title"],
                summary=item["summary"],
                priority=item["priority"],
                status=LeadStatus.PENDING_REVIEW,
                confidence=item["confidence"],
                supporting_evidence_ids=item["supporting_evidence_ids"],
                supporting_findings=item["supporting_findings"],
                reasoning_factors=item["reasoning_factors"],
                reasoning_chain=item["reasoning_chain"],
                next_recommended_actions=item["next_recommended_actions"],
                analysis_details=item["analysis_details"],
                disclaimer=item["disclaimer"],
            )
            db.add(lead_db)

        await db.commit()
        refreshed = await db.execute(
            select(Lead).filter(Lead.case_id == case_id).order_by(Lead.created_at.desc())
        )
        return list(refreshed.scalars().all())

    @staticmethod
    def serialize_lead(l: Lead) -> Dict[str, Any]:
        """Serializes a Lead ORM model into the unified API contract expected by the frontend."""
        details = l.analysis_details if isinstance(l.analysis_details, dict) else {}
        st = l.status.value if hasattr(l.status, "value") else str(l.status)
        facts = details.get("directly_established_facts") or l.reasoning_factors or []
        inferences = details.get("inferences") or (l.reasoning_chain if isinstance(l.reasoning_chain, list) else [])
        unknowns = details.get("unknowns_and_limitations") or []
        alternatives = details.get("alternative_explanations") or []
        line_refs = details.get("exact_source_line_references") or []
        next_actions = l.next_recommended_actions or []
        prov = "HUMAN_INVESTIGATOR_DECISION" if l.reviewed_at else "AI_GENERATED_RECOMMENDATION"

        conf_level = details.get("confidence_level")
        if not conf_level:
            c_val = float(l.confidence or 0.0)
            conf_level = "HIGH" if c_val >= 0.80 else ("MODERATE" if c_val >= 0.55 else "LOW")

        return {
            "id": l.id,
            "lead_id": l.id,
            "case_id": l.case_id,
            "title": l.title,
            "priority": l.priority or "MEDIUM",
            "summary": l.summary,
            "confidence": l.confidence,
            "confidence_level": conf_level,
            "confidence_methodology": details.get("confidence_methodology"),
            "supporting_evidence": l.supporting_evidence_ids or [],
            "supporting_evidence_ids": l.supporting_evidence_ids or [],
            "supporting_findings": l.supporting_findings or [],
            "directly_established_facts": facts,
            "inferences": inferences,
            "unknowns_and_limitations": unknowns,
            "alternative_explanations": alternatives,
            "exact_source_line_references": line_refs,
            "investigative_hypothesis": details.get("investigative_hypothesis"),
            "priority_rationale": details.get("priority_rationale"),
            "confidence_rationale": details.get("confidence_rationale"),
            "reasoning_factors": l.reasoning_factors or facts,
            "reasoning_chain": l.reasoning_chain or inferences,
            "recommended_next_action": next_actions,
            "next_recommended_actions": next_actions,
            "status": st,
            "disclaimer": getattr(l, "disclaimer", LEAD_DISCLAIMER_TEXT),
            "provenance_type": prov,
            "created_at": l.created_at.isoformat() if hasattr(l.created_at, "isoformat") and l.created_at else l.created_at,
            "reviewed_at": l.reviewed_at.isoformat() if hasattr(l.reviewed_at, "isoformat") and l.reviewed_at else l.reviewed_at,
            "reviewed_by": l.reviewed_by,
            "reviewer_notes": l.reviewer_notes,
        }
