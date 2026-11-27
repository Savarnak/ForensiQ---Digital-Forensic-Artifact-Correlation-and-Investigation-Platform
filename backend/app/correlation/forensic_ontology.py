"""
Forensic Relationship Ontology & Models.
ForensiQ Phase 8.4.3 — Evidence-Grounded Typed Forensic Relationship Engine.

Defines standardized typed forensic relationships with explicit evidence provenance,
semantic validation constraints, and direct vs inferred classifications.
"""
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field, ConfigDict


class ForensicRelationshipType:
    # 1. Identity Relationships
    MEMBER_OF = "MEMBER_OF"
    HAS_UID = "HAS_UID"
    ACCOUNT_DEFINED_IN = "ACCOUNT_DEFINED_IN"
    USER_HOME_DIRECTORY = "USER_HOME_DIRECTORY"

    # 2. Authentication Relationships
    AUTHENTICATED_VIA = "AUTHENTICATED_VIA"
    AUTHENTICATION_ATTEMPTED_AS = "AUTHENTICATION_ATTEMPTED_AS"
    FAILED_AUTHENTICATION = "FAILED_AUTHENTICATION"
    EXECUTED_VIA_SUDO = "EXECUTED_VIA_SUDO"
    EXECUTED_WITH_PRIVILEGE = "EXECUTED_WITH_PRIVILEGE"

    # 3. Network & Host Resolution
    RESOLVES_TO = "RESOLVES_TO"
    HOSTNAME_ALIAS_OF = "HOSTNAME_ALIAS_OF"
    COMMAND_TARGETS_HOST = "COMMAND_TARGETS_HOST"
    TARGETED_REMOTE_HOST = "TARGETED_REMOTE_HOST"

    # 4. Command & Process Execution
    EXECUTED_SHELL_COMMAND = "EXECUTED_SHELL_COMMAND"
    EXECUTED_COMMAND = "EXECUTED_COMMAND"
    COMMAND_REFERENCES_FILE = "COMMAND_REFERENCES_FILE"
    COMMAND_REFERENCES_IP = "COMMAND_REFERENCES_IP"
    CORRELATED_EXECUTION = "CORRELATED_EXECUTION"

    # 5. Filesystem Relationships
    LOCATED_IN_DIRECTORY = "LOCATED_IN_DIRECTORY"
    OWNED_BY_USER = "OWNED_BY_USER"
    FILE_METADATA_RECORDED_IN = "FILE_METADATA_RECORDED_IN"
    DIRECTORY_CONTAINS_FILE = "DIRECTORY_CONTAINS_FILE"

    # 6. Provenance Relationships
    EXTRACTED_FROM = "EXTRACTED_FROM"
    OBSERVED_IN = "OBSERVED_IN"
    DERIVED_FROM = "DERIVED_FROM"


class TypedForensicRelationship(BaseModel):
    """
    Standardized, verifiable digital forensic relationship representation.
    """
    model_config = ConfigDict(from_attributes=True)

    relationship_id: str = Field(default_factory=lambda: f"REL-{uuid.uuid4().hex[:8].upper()}")
    source_entity: str  # Name or identifier of source entity
    target_entity: str  # Name or identifier of target entity
    relationship_type: str  # One of ForensicRelationshipType
    classification: str = "OBSERVED"  # OBSERVED (directly observed in line) or INFERRED (cross-source deduction)
    category: str = "SYSTEM_RELATIONSHIP"  # IDENTITY, AUTHENTICATION, NETWORK, COMMAND, FILESYSTEM, PROVENANCE

    case_id: Optional[str] = None
    investigation_run_id: Optional[str] = None

    # Evidence Requirements & Provenance
    evidence_source: str  # e.g. "03-extracted/etc/group:Line 2"
    source_artifact: str  # e.g. "03-extracted/etc/group"
    source_line_reference: str  # e.g. "Line 2"
    supporting_evidence_id: Optional[str] = None

    description: str  # Plain English explanation of the relationship
    derivation_method: str = "PARSED_ARTIFACT"  # PARSED_ARTIFACT, DUAL_SOURCE_CORRELATION, CROSS_EVIDENCE_INFERENCE
    confidence: float = 1.0  # 1.0 for directly observed evidence, 0.85-0.95 for justified inferences
    verification_status: str = "VERIFIED"  # VERIFIED, UNVERIFIED, HYPOTHESIS
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    properties: Dict[str, Any] = Field(default_factory=dict)
    rejection_reason: Optional[str] = None


class ForensicRelationshipValidator:
    """
    Strict semantic validation engine enforcing valid entity pair combinations,
    provenance requirements, and rejecting unsupported or generic pairwise token co-occurrences.
    """

    ALLOWED_RELATIONSHIP_TYPES = {
        ForensicRelationshipType.MEMBER_OF,
        ForensicRelationshipType.HAS_UID,
        ForensicRelationshipType.ACCOUNT_DEFINED_IN,
        ForensicRelationshipType.USER_HOME_DIRECTORY,
        ForensicRelationshipType.AUTHENTICATED_VIA,
        ForensicRelationshipType.AUTHENTICATION_ATTEMPTED_AS,
        ForensicRelationshipType.FAILED_AUTHENTICATION,
        ForensicRelationshipType.EXECUTED_VIA_SUDO,
        ForensicRelationshipType.EXECUTED_WITH_PRIVILEGE,
        ForensicRelationshipType.RESOLVES_TO,
        ForensicRelationshipType.HOSTNAME_ALIAS_OF,
        ForensicRelationshipType.COMMAND_TARGETS_HOST,
        ForensicRelationshipType.TARGETED_REMOTE_HOST,
        ForensicRelationshipType.EXECUTED_SHELL_COMMAND,
        ForensicRelationshipType.EXECUTED_COMMAND,
        ForensicRelationshipType.COMMAND_REFERENCES_FILE,
        ForensicRelationshipType.COMMAND_REFERENCES_IP,
        ForensicRelationshipType.CORRELATED_EXECUTION,
        ForensicRelationshipType.LOCATED_IN_DIRECTORY,
        ForensicRelationshipType.OWNED_BY_USER,
        ForensicRelationshipType.FILE_METADATA_RECORDED_IN,
        ForensicRelationshipType.DIRECTORY_CONTAINS_FILE,
        ForensicRelationshipType.EXTRACTED_FROM,
        ForensicRelationshipType.OBSERVED_IN,
        ForensicRelationshipType.DERIVED_FROM
    }

    @classmethod
    def validate(cls, rel: TypedForensicRelationship) -> Tuple[bool, Optional[str]]:
        # 1. Check valid source and target
        if not rel.source_entity or not str(rel.source_entity).strip():
            return False, "Source entity is empty or invalid"
        if not rel.target_entity or not str(rel.target_entity).strip():
            return False, "Target entity is empty or invalid"

        # 2. Prevent self-loop relationships unless explicitly permitted
        if str(rel.source_entity).strip().lower() == str(rel.target_entity).strip().lower():
            return False, f"Self-referential relationship '{rel.source_entity}' -> '{rel.target_entity}' is disallowed"

        # 3. Check allowed relationship type
        if rel.relationship_type not in cls.ALLOWED_RELATIONSHIP_TYPES:
            return False, f"Unsupported relationship type: {rel.relationship_type}"

        # 4. Enforce mandatory evidence provenance
        if not rel.evidence_source or not rel.evidence_source.strip():
            return False, f"Missing evidence provenance for relationship {rel.relationship_type}"

        # 5. Check semantic constraints by type
        rtype = rel.relationship_type

        # MEMBER_OF: User must belong to group
        if rtype == ForensicRelationshipType.MEMBER_OF:
            if not rel.source_artifact or "group" not in rel.source_artifact.lower():
                return False, "MEMBER_OF requires /etc/group artifact provenance"

        # RESOLVES_TO: IP to hostname
        if rtype == ForensicRelationshipType.RESOLVES_TO:
            if not rel.source_artifact or "hosts" not in rel.source_artifact.lower():
                return False, "RESOLVES_TO requires /etc/hosts artifact provenance"

        # AUTHENTICATED_VIA / FAILED_AUTHENTICATION: requires auth log
        if rtype in (ForensicRelationshipType.AUTHENTICATED_VIA, ForensicRelationshipType.FAILED_AUTHENTICATION):
            if not rel.source_artifact or "auth" not in rel.source_artifact.lower():
                return False, f"{rtype} requires auth.log artifact provenance"

        # EXECUTED_VIA_SUDO: requires sudo log
        if rtype == ForensicRelationshipType.EXECUTED_VIA_SUDO:
            if not rel.source_artifact or "auth" not in rel.source_artifact.lower():
                return False, "EXECUTED_VIA_SUDO requires auth.log sudo log provenance"

        # EXECUTED_SHELL_COMMAND: requires bash history
        if rtype == ForensicRelationshipType.EXECUTED_SHELL_COMMAND:
            if not rel.source_artifact or "history" not in rel.source_artifact.lower():
                return False, "EXECUTED_SHELL_COMMAND requires shell history provenance"

        # TARGETED_REMOTE_HOST & CORRELATED_EXECUTION: require dual-source correlation
        if rtype in (ForensicRelationshipType.TARGETED_REMOTE_HOST, ForensicRelationshipType.CORRELATED_EXECUTION):
            if rel.classification != "INFERRED":
                return False, f"{rtype} must be classified as INFERRED dual-source correlation"

        return True, None
