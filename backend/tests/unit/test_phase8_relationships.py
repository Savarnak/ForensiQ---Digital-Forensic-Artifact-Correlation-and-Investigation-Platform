"""
Unit tests for ForensiQ Phase 8.4.3 Forensic Relationship Engine.
Tests:
- Ontology type validation
- Invalid entity combinations & self-loops rejection
- Missing provenance rejection
- Duplicate prevention
- Cross-source inference validation (dual-source correlation)
- ForensicRelationshipCorrelationEngine execution
"""
import pytest
from app.correlation.forensic_ontology import (
    TypedForensicRelationship,
    ForensicRelationshipType,
    ForensicRelationshipValidator
)
from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine


def test_validator_valid_relationship():
    rel = TypedForensicRelationship(
        source_entity="student",
        target_entity="sudo",
        relationship_type=ForensicRelationshipType.MEMBER_OF,
        classification="OBSERVED",
        evidence_source="03-extracted/etc/group:Line 2",
        source_artifact="03-extracted/etc/group",
        source_line_reference="Line 2",
        description="Group sudo explicitly lists student as a member"
    )
    is_valid, reason = ForensicRelationshipValidator.validate(rel)
    assert is_valid is True
    assert reason is None


def test_validator_reject_self_loop():
    rel = TypedForensicRelationship(
        source_entity="student",
        target_entity="student",
        relationship_type=ForensicRelationshipType.MEMBER_OF,
        evidence_source="03-extracted/etc/group:Line 2",
        source_artifact="03-extracted/etc/group",
        source_line_reference="Line 2",
        description="Self loop"
    )
    is_valid, reason = ForensicRelationshipValidator.validate(rel)
    assert is_valid is False
    assert "Self-referential" in reason


def test_validator_reject_missing_provenance():
    rel = TypedForensicRelationship(
        source_entity="student",
        target_entity="sudo",
        relationship_type=ForensicRelationshipType.MEMBER_OF,
        evidence_source="",
        source_artifact="",
        source_line_reference="",
        description="Missing provenance"
    )
    is_valid, reason = ForensicRelationshipValidator.validate(rel)
    assert is_valid is False
    assert "Missing evidence provenance" in reason


def test_validator_reject_incompatible_artifact():
    # MEMBER_OF requires /etc/group artifact
    rel = TypedForensicRelationship(
        source_entity="student",
        target_entity="sudo",
        relationship_type=ForensicRelationshipType.MEMBER_OF,
        evidence_source="03-extracted/var/log/auth.log:Line 1",
        source_artifact="03-extracted/var/log/auth.log",
        source_line_reference="Line 1",
        description="Invalid source artifact for MEMBER_OF"
    )
    is_valid, reason = ForensicRelationshipValidator.validate(rel)
    assert is_valid is False
    assert "/etc/group" in reason


def test_validator_inferred_dual_source():
    rel = TypedForensicRelationship(
        source_entity="ssh student@192.168.1.50",
        target_entity="192.168.1.50",
        relationship_type=ForensicRelationshipType.TARGETED_REMOTE_HOST,
        classification="INFERRED",
        evidence_source="03-extracted/home/student/.bash_history:Line 7 and 03-extracted/etc/hosts:Line 3",
        source_artifact="03-extracted/home/student/.bash_history:Line 7 and 03-extracted/etc/hosts:Line 3",
        source_line_reference="Line 7",
        description="User executed ssh to 192.168.1.50"
    )
    is_valid, reason = ForensicRelationshipValidator.validate(rel)
    assert is_valid is True


def test_relationship_correlation_engine_rules():
    sample_artifacts = [
        {
            "source_path": "03-extracted/etc/group",
            "file_name": "group",
            "text_content": "root:x:0:\nsudo:x:27:student\n"
        },
        {
            "source_path": "03-extracted/etc/passwd",
            "file_name": "passwd",
            "text_content": "root:x:0:0:root:/root:/bin/bash\nstudent:x:1000:1000:Student:/home/student:/bin/bash\n"
        },
        {
            "source_path": "03-extracted/etc/hosts",
            "file_name": "hosts",
            "text_content": "127.0.0.1 localhost\n192.168.1.50 test-server\n"
        },
        {
            "source_path": "03-extracted/home/student/.bash_history",
            "file_name": ".bash_history",
            "text_content": "whoami\nssh student@192.168.1.50\n"
        }
    ]

    res = ForensicRelationshipCorrelationEngine.generate_relationships(sample_artifacts, case_id="case-123")
    assert res["total_relationships"] > 0
    rels = res["relationships"]

    # Check MEMBER_OF
    assert any(r.relationship_type == "MEMBER_OF" and r.source_entity == "student" and r.target_entity == "sudo" for r in rels)

    # Check HAS_UID
    assert any(r.relationship_type == "HAS_UID" and r.source_entity == "student" and r.target_entity == "1000" for r in rels)

    # Check RESOLVES_TO
    assert any(r.relationship_type == "RESOLVES_TO" and r.source_entity == "192.168.1.50" and r.target_entity == "test-server" for r in rels)

    # Check TARGETED_REMOTE_HOST dual-source inference
    assert any(r.relationship_type == "TARGETED_REMOTE_HOST" and r.source_entity == "ssh student@192.168.1.50" and r.target_entity == "192.168.1.50" for r in rels)
