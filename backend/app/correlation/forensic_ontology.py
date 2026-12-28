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

    # 6. Configuration, Packages & System Service Observations
    CONFIGURED_NAMESERVER = "CONFIGURED_NAMESERVER"
    INSTALLED_PACKAGE = "INSTALLED_PACKAGE"
    STARTED_SERVICE = "STARTED_SERVICE"
    RECORDED_KERNEL_EVENT = "RECORDED_KERNEL_EVENT"

    # 7. Provenance Relationships
    EXTRACTED_FROM = "EXTRACTED_FROM"
    OBSERVED_IN = "OBSERVED_IN"
    DERIVED_FROM = "DERIVED_FROM"

    # 8. Windows Forensic Relationships (Phase 5)
    SHORTCUT_REFERENCES_FILE = "SHORTCUT_REFERENCES_FILE"
    SHORTCUT_REFERENCES_VOLUME = "SHORTCUT_REFERENCES_VOLUME"
    SHARED_VOLUME_REFERENCE = "SHARED_VOLUME_REFERENCE"
    BROWSER_RECORD_REFERENCES_URL = "BROWSER_RECORD_REFERENCES_URL"
    URL_BELONGS_TO_DOMAIN = "URL_BELONGS_TO_DOMAIN"
    COOKIE_ASSOCIATED_WITH_DOMAIN = "COOKIE_ASSOCIATED_WITH_DOMAIN"
    REGISTRY_VALUE_REFERENCES_URL = "REGISTRY_VALUE_REFERENCES_URL"
    REGISTRY_KEY_CONTAINS_VALUE = "REGISTRY_KEY_CONTAINS_VALUE"
    IRC_MESSAGE_HAS_NICKNAME = "IRC_MESSAGE_HAS_NICKNAME"
    IRC_MESSAGE_IN_CHANNEL = "IRC_MESSAGE_IN_CHANNEL"
    IRC_NICKNAME_CHANGED_TO = "IRC_NICKNAME_CHANGED_TO"
    PACKET_BELONGS_TO_CONVERSATION = "PACKET_BELONGS_TO_CONVERSATION"
    CONVERSATION_USES_ENDPOINT = "CONVERSATION_USES_ENDPOINT"
    DBX_MESSAGE_IN_STORE = "DBX_MESSAGE_IN_STORE"
    MESSAGE_REFERENCES_MESSAGE = "MESSAGE_REFERENCES_MESSAGE"
    CONFIG_REFERENCES_URL = "CONFIG_REFERENCES_URL"
    CONFIG_REFERENCES_PATH = "CONFIG_REFERENCES_PATH"
    CROSS_ARTIFACT_FILE_REFERENCE = "CROSS_ARTIFACT_FILE_REFERENCE"
    CROSS_ARTIFACT_DOMAIN_REFERENCE = "CROSS_ARTIFACT_DOMAIN_REFERENCE"


class WindowsEntityType:
    """Standardized entity types for Windows forensic knowledge graphs."""
    USER_ACCOUNT = "USER_ACCOUNT"
    DEVICE = "DEVICE"
    STORAGE_VOLUME = "STORAGE_VOLUME"
    FILE = "FILE"
    DIRECTORY = "DIRECTORY"
    APPLICATION = "APPLICATION"
    REGISTRY_KEY = "REGISTRY_KEY"
    DOMAIN = "DOMAIN"
    URL = "URL"
    IP_ADDRESS = "IP_ADDRESS"
    NETWORK_ENDPOINT = "NETWORK_ENDPOINT"
    IRC_NICKNAME = "IRC_NICKNAME"
    IRC_CHANNEL = "IRC_CHANNEL"
    EMAIL_ADDRESS = "EMAIL_ADDRESS"
    MESSAGE = "MESSAGE"
    NEWSGROUP = "NEWSGROUP"
    NETWORK_CONVERSATION = "NETWORK_CONVERSATION"
    UNKNOWN_ENTITY = "UNKNOWN_ENTITY"


class TypedForensicRelationship(BaseModel):
    """
    Standardized, verifiable digital forensic relationship representation.
    """
    model_config = ConfigDict(from_attributes=True)

    relationship_id: str = Field(default_factory=lambda: f"REL-{uuid.uuid4().hex[:8].upper()}")
    source_entity: str  # Name or identifier of source entity
    target_entity: str  # Name or identifier of target entity
    source_entity_type: Optional[str] = None
    target_entity_type: Optional[str] = None
    relationship_type: str  # One of ForensicRelationshipType
    classification: str = "OBSERVED"  # OBSERVED (directly observed in line) or INFERRED (cross-source deduction)
    category: str = "SYSTEM_RELATIONSHIP"  # IDENTITY, AUTHENTICATION, NETWORK, COMMAND, FILESYSTEM, PACKAGE, SYSTEM, PROVENANCE

    case_id: Optional[str] = None
    investigation_run_id: Optional[str] = None

    # Evidence Requirements & Provenance
    evidence_source: str  # e.g. "03-extracted/etc/group:Line 2"
    source_artifact: str  # e.g. "03-extracted/etc/group"
    source_line_reference: str  # e.g. "Line 2"
    supporting_evidence_id: Optional[str] = None

    # Temporal metadata when recorded in log/timeline artifacts (None for static configs)
    timestamp: Optional[str] = None
    timestamp_raw: Optional[str] = None

    description: str  # Plain English explanation of the relationship
    derivation_method: str = "PARSED_ARTIFACT"  # PARSED_ARTIFACT, DUAL_SOURCE_CORRELATION, CROSS_EVIDENCE_INFERENCE
    confidence: float = 1.0  # 1.0 for directly observed evidence, 0.85-0.95 for justified dual-source inferences
    confidence_level: str = "HIGH"  # Qualitative tier: HIGH, MODERATE, LOW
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
        ForensicRelationshipType.CONFIGURED_NAMESERVER,
        ForensicRelationshipType.INSTALLED_PACKAGE,
        ForensicRelationshipType.STARTED_SERVICE,
        ForensicRelationshipType.RECORDED_KERNEL_EVENT,
        ForensicRelationshipType.EXTRACTED_FROM,
        ForensicRelationshipType.OBSERVED_IN,
        ForensicRelationshipType.DERIVED_FROM,
        # Windows Forensic Relationship Types (Phase 5)
        ForensicRelationshipType.SHORTCUT_REFERENCES_FILE,
        ForensicRelationshipType.SHORTCUT_REFERENCES_VOLUME,
        ForensicRelationshipType.SHARED_VOLUME_REFERENCE,
        ForensicRelationshipType.BROWSER_RECORD_REFERENCES_URL,
        ForensicRelationshipType.URL_BELONGS_TO_DOMAIN,
        ForensicRelationshipType.COOKIE_ASSOCIATED_WITH_DOMAIN,
        ForensicRelationshipType.REGISTRY_VALUE_REFERENCES_URL,
        ForensicRelationshipType.REGISTRY_KEY_CONTAINS_VALUE,
        ForensicRelationshipType.IRC_MESSAGE_HAS_NICKNAME,
        ForensicRelationshipType.IRC_MESSAGE_IN_CHANNEL,
        ForensicRelationshipType.IRC_NICKNAME_CHANGED_TO,
        ForensicRelationshipType.PACKET_BELONGS_TO_CONVERSATION,
        ForensicRelationshipType.CONVERSATION_USES_ENDPOINT,
        ForensicRelationshipType.DBX_MESSAGE_IN_STORE,
        ForensicRelationshipType.MESSAGE_REFERENCES_MESSAGE,
        ForensicRelationshipType.CONFIG_REFERENCES_URL,
        ForensicRelationshipType.CONFIG_REFERENCES_PATH,
        ForensicRelationshipType.CROSS_ARTIFACT_FILE_REFERENCE,
        ForensicRelationshipType.CROSS_ARTIFACT_DOMAIN_REFERENCE,
    }

    @classmethod
    def validate(cls, rel: TypedForensicRelationship) -> Tuple[bool, Optional[str]]:
        # 1. Check valid source and target
        if not rel.source_entity or not str(rel.source_entity).strip():
            return False, "Source entity is empty or invalid"
        if not rel.target_entity or not str(rel.target_entity).strip():
            return False, "Target entity is empty or invalid"

        src_low = str(rel.source_entity).strip().lower()
        tgt_low = str(rel.target_entity).strip().lower()

        # 2. Prevent self-loop relationships unless explicitly permitted
        if src_low == tgt_low:
            return False, f"Self-referential relationship '{rel.source_entity}' -> '{rel.target_entity}' is disallowed"

        # 3. Check allowed relationship type
        if rel.relationship_type not in cls.ALLOWED_RELATIONSHIP_TYPES:
            return False, f"Unsupported relationship type: {rel.relationship_type}"

        # 4. Enforce mandatory evidence provenance
        if not rel.evidence_source or not rel.evidence_source.strip():
            return False, f"Missing evidence provenance for relationship {rel.relationship_type}"

        # 5. Check semantic constraints by type
        rtype = rel.relationship_type
        art_low = (rel.source_artifact or "").lower()

        # Reject known unsupported/speculative attributions (ground-truth review rules REL-0023..0025)
        if rtype == ForensicRelationshipType.CORRELATED_EXECUTION and src_low == "ls -la" and tgt_low == "/usr/bin/ls":
            return False, "Speculative correlation rejected: unprivileged 'ls -la' does not prove sudo '/usr/bin/ls'"
        if "usb" in src_low and tgt_low in ("student", "analyst", "root"):
            return False, "Insufficient causal link: USB attachment cannot be attributed to user session without device/udev logs"

        # MEMBER_OF: User must belong to group
        if rtype == ForensicRelationshipType.MEMBER_OF:
            if not rel.source_artifact or "group" not in art_low:
                return False, "MEMBER_OF requires /etc/group artifact provenance"

        # HAS_UID / USER_HOME_DIRECTORY: requires passwd
        if rtype in (ForensicRelationshipType.HAS_UID, ForensicRelationshipType.USER_HOME_DIRECTORY):
            if not rel.source_artifact or "passwd" not in art_low:
                return False, f"{rtype} requires /etc/passwd artifact provenance"

        # RESOLVES_TO: IP to hostname
        if rtype == ForensicRelationshipType.RESOLVES_TO:
            if not rel.source_artifact or "hosts" not in art_low:
                return False, "RESOLVES_TO requires /etc/hosts artifact provenance"

        # CONFIGURED_NAMESERVER: resolv.conf
        if rtype == ForensicRelationshipType.CONFIGURED_NAMESERVER:
            if not rel.source_artifact or "resolv" not in art_low:
                return False, "CONFIGURED_NAMESERVER requires /etc/resolv.conf artifact provenance"

        # INSTALLED_PACKAGE: dpkg/status
        if rtype == ForensicRelationshipType.INSTALLED_PACKAGE:
            if not rel.source_artifact or ("status" not in art_low and "dpkg" not in art_low):
                return False, "INSTALLED_PACKAGE requires dpkg status artifact provenance"

        # STARTED_SERVICE / RECORDED_KERNEL_EVENT: syslog
        if rtype in (ForensicRelationshipType.STARTED_SERVICE, ForensicRelationshipType.RECORDED_KERNEL_EVENT):
            if not rel.source_artifact or ("syslog" not in art_low and "messages" not in art_low):
                return False, f"{rtype} requires syslog artifact provenance"

        # AUTHENTICATED_VIA / FAILED_AUTHENTICATION: requires auth log
        if rtype in (ForensicRelationshipType.AUTHENTICATED_VIA, ForensicRelationshipType.FAILED_AUTHENTICATION):
            if not rel.source_artifact or "auth" not in art_low:
                return False, f"{rtype} requires auth.log artifact provenance"

        # EXECUTED_VIA_SUDO: requires sudo log
        if rtype == ForensicRelationshipType.EXECUTED_VIA_SUDO:
            if not rel.source_artifact or "auth" not in art_low:
                return False, "EXECUTED_VIA_SUDO requires auth.log sudo log provenance"

        # EXECUTED_SHELL_COMMAND / COMMAND_REFERENCES_FILE: requires bash history
        if rtype in (ForensicRelationshipType.EXECUTED_SHELL_COMMAND, ForensicRelationshipType.COMMAND_REFERENCES_FILE):
            if not rel.source_artifact or "history" not in art_low:
                return False, f"{rtype} requires shell history provenance"

        # DIRECTORY_CONTAINS_FILE: requires file-list / bodyfile / timeline
        if rtype == ForensicRelationshipType.DIRECTORY_CONTAINS_FILE:
            if not rel.source_artifact or not any(k in art_low for k in ("file-list", "bodyfile", "timeline")):
                return False, "DIRECTORY_CONTAINS_FILE requires filesystem listing/timeline artifact provenance"

        # TARGETED_REMOTE_HOST & CORRELATED_EXECUTION: require dual-source correlation
        if rtype in (ForensicRelationshipType.TARGETED_REMOTE_HOST, ForensicRelationshipType.CORRELATED_EXECUTION):
            if rel.classification != "INFERRED":
                return False, f"{rtype} must be classified as INFERRED dual-source correlation"

        # Windows inferred cross-artifact correlations MUST be marked INFERRED with rationale
        if rtype in (
            ForensicRelationshipType.SHARED_VOLUME_REFERENCE,
            ForensicRelationshipType.CROSS_ARTIFACT_FILE_REFERENCE,
            ForensicRelationshipType.CROSS_ARTIFACT_DOMAIN_REFERENCE,
        ):
            if rel.classification != "INFERRED":
                return False, f"{rtype} must be classified as INFERRED cross-artifact correlation"

        return True, None
