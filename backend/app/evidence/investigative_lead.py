"""
Evidence-Grounded Investigative Lead Schema & Model.
ForensiQ Phase 8.4.5.

Defines the comprehensive investigative lead representation:
- Title, plain-English summary, investigative hypothesis
- Supporting observations, events, relationships, anomalies
- Directly established facts vs inferences vs unknowns & limitations
- Alternative explanations & recommended investigative actions
- Transparent priority & documented rationale
"""
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field, ConfigDict

LEAD_DISCLAIMER_TEXT = (
    "Investigative aid provided for officer/analyst review. "
    "Does not constitute a determination of guilt or administrative finding."
)

class LeadPriority:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

class EvidenceGroundedLead(BaseModel):
    """
    Standardized, verifiable digital forensic investigative lead representation.
    """
    model_config = ConfigDict(from_attributes=True)

    lead_id: str = Field(default_factory=lambda: f"LEAD-{uuid.uuid4().hex[:8].upper()}")
    case_id: Optional[str] = None
    investigation_run_id: Optional[str] = None

    # Title & Core Narrative
    lead_title: str
    plain_english_summary: str
    investigative_hypothesis: str

    # Evidence & Provenance Traceability
    supporting_observations: List[str] = Field(default_factory=list)
    supporting_event_ids: List[str] = Field(default_factory=list)
    supporting_relationship_ids: List[str] = Field(default_factory=list)
    supporting_anomaly_ids: List[str] = Field(default_factory=list)
    evidence_references: List[str] = Field(default_factory=list)
    exact_source_line_references: List[str] = Field(default_factory=list)

    # Forensic Rigor Breakdown
    directly_established_facts: List[str] = Field(default_factory=list)
    inferences: List[str] = Field(default_factory=list)
    unknowns_and_limitations: List[str] = Field(default_factory=list)
    alternative_explanations: List[str] = Field(default_factory=list)
    recommended_investigative_actions: List[str] = Field(default_factory=list)

    # Priority, Confidence, & Documented Rationale
    priority: str = LeadPriority.MEDIUM  # HIGH, MEDIUM, LOW
    priority_rationale: str
    confidence: float = 0.75
    confidence_level: str = "MODERATE"  # HIGH, MODERATE, LOW (qualitative evidentiary strength)
    confidence_rationale: str
    confidence_methodology: str = (
        "Qualitative rubric: HIGH = directly observed in primary artifact(s) with exact line provenance "
        "and independently corroborated across multiple local sources (scoped strictly to local observations); "
        "MODERATE = directly observed artifact(s) where execution outcome, attribution, or causal link depends on unrecorded evidence; "
        "LOW = single-source observation lacking cross-artifact context."
    )

    # Review Status & Audit
    human_review_status: str = "PENDING_REVIEW"  # PENDING_REVIEW, ACCEPTED_FOR_INVESTIGATION, REQUESTED_MORE_EVIDENCE, MODIFIED_HYPOTHESIS, REJECTED
    reviewer_identity: Optional[str] = None
    reviewer_notes: Optional[str] = None
    reviewed_at: Optional[str] = None
    disclaimer: str = LEAD_DISCLAIMER_TEXT
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    properties: Dict[str, Any] = Field(default_factory=dict)
