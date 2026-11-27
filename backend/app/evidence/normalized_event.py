"""
Normalized Forensic Event Model & Schema.
ForensiQ Phase 8.4.2 — Evidence-Based Forensic Timeline Reconstruction.
"""
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field, ConfigDict


class NormalizedForensicEvent(BaseModel):
    """
    Standardized, verifiable digital forensic event representation.
    Ensures complete provenance, exact timestamp precision, and auditability.
    """
    model_config = ConfigDict(from_attributes=True)

    event_id: str = Field(default_factory=lambda: f"EVT-{uuid.uuid4().hex[:8].upper()}")
    case_id: Optional[str] = None
    investigation_run_id: Optional[str] = None

    # Event Categorization
    event_type: str  # e.g., SSH_LOGIN_SUCCESS, SUDO_COMMAND_EXECUTION, SHELL_COMMAND, FILESYSTEM_MACB
    category: str = "SYSTEM_ACTIVITY"  # AUTHENTICATION, SYSTEM_ACTIVITY, SHELL_ACTIVITY, FILESYSTEM_ACTIVITY

    # Timestamp Normalization
    event_timestamp: Optional[str] = None  # ISO 8601 UTC string: YYYY-MM-DDTHH:MM:SSZ or None for undated
    timestamp_raw: Optional[str] = None  # Exact original timestamp string from artifact
    timestamp_timezone: str = "UTC"  # Timezone normalized to or assumed
    timestamp_precision: str = "SECOND"  # SECOND, MILLISECOND, DAY, UNKNOWN, NONE
    timestamp_source: str = "ARTIFACT_HEADER"  # LOG_HEADER, EXIF, MACTIME, NONE
    is_timestamp_ambiguous: bool = False
    inferred_year: Optional[int] = None
    inferred_year_basis: Optional[str] = None

    # Provenance & Traceability
    source_evidence_id: Optional[str] = None
    source_filename: str
    source_line_reference: str  # Line number, lines range, or record index
    provenance: Dict[str, Any] = Field(default_factory=dict)

    # Forensic Actors & Targets
    actor: Optional[str] = None  # User account, process, or daemon responsible
    action: Optional[str] = None  # Executed command, login attempt, inode change
    target: Optional[str] = None  # Destination IP, target account, modified file/inode

    # Descriptions & Raw Event
    raw_event: str  # Exact raw line or record
    normalized_description: str  # Plain English, verified summary
    confidence: float = 1.0  # 1.0 for directly observed lines
    verification_status: str = "DIRECTLY_OBSERVED"  # DIRECTLY_OBSERVED, INFERRED, CORROBORATED
    related_entities: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
