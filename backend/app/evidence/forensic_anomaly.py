"""
Explainable Forensic Anomaly Schema & Ontology.
ForensiQ Phase 8.4.4.

Defines the structured ForensicAnomaly model, documented severity criteria,
and explainability fields answering:
1. What happened?
2. Where was it observed?
3. Why was it flagged?
4. Which evidence supports it?
5. What is directly known?
6. What remains uncertain?
7. What should an investigator examine next?
"""
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field, ConfigDict


class AnomalyCategory:
    AUTHENTICATION = "AUTHENTICATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    NETWORK_ACTIVITY = "NETWORK_ACTIVITY"
    COMMAND_EXECUTION = "COMMAND_EXECUTION"
    FILESYSTEM = "FILESYSTEM"
    HARDWARE_PERIPHERAL = "HARDWARE_PERIPHERAL"


class AnomalySeverity:
    LOW = "LOW"            # Informational anomaly with benign explanation likely
    MEDIUM = "MEDIUM"      # Notable deviation requiring routine corroboration
    HIGH = "HIGH"          # Significant security anomaly (e.g. unknown account probe, unexpected hardware)
    CRITICAL = "CRITICAL"  # Confirmed multi-stage exploit or unauthorized administrative alteration


class ForensicAnomaly(BaseModel):
    """
    Standardized, explainable digital forensic anomaly representation.
    """
    model_config = ConfigDict(from_attributes=True)

    anomaly_id: str = Field(default_factory=lambda: f"ANOM-{uuid.uuid4().hex[:8].upper()}")
    case_id: Optional[str] = None
    investigation_run_id: Optional[str] = None

    anomaly_category: str  # AnomalyCategory
    title: str
    plain_english_explanation: str
    supporting_observation: str

    # Evidence Traceability
    source_evidence_id: Optional[str] = None
    source_filename: str
    exact_source_line: str  # Line reference or record ID
    evidence_source: str  # e.g. "03-extracted/var/log/auth.log:Line 3"

    # Correlated Context
    related_entity_ids: List[str] = Field(default_factory=list)
    related_event_ids: List[str] = Field(default_factory=list)
    related_relationship_ids: List[str] = Field(default_factory=list)

    # Detection Rationale
    detection_rule: str
    detection_rationale: str
    classification: str = "OBSERVED"  # OBSERVED or INFERRED
    confidence: float = 0.85
    severity: str = AnomalySeverity.MEDIUM  # LOW, MEDIUM, HIGH, CRITICAL
    severity_criteria: str  # Documented explanation of why this severity was assigned

    # 7-Point Explainability Breakdown
    what_happened: str
    where_observed: str
    why_flagged: str
    evidence_support: str
    what_is_known: str
    what_remains_uncertain: str
    recommended_action: str
    limitations: str

    # Verification & Human Review Workflow
    verification_status: str = "NEEDS_MANUAL_REVIEW"  # NEEDS_MANUAL_REVIEW, MARKED_FOR_INVESTIGATION, CONFIRMED_OBSERVATION, REJECTED
    reviewer_identity: Optional[str] = None
    reviewer_action: Optional[str] = None
    reviewer_notes: Optional[str] = None
    review_timestamp: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    properties: Dict[str, Any] = Field(default_factory=dict)
