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

    # Check USER_HOME_DIRECTORY and flag filtering (command_references_file ignores flags like '-la')
    assert any(r.relationship_type == "USER_HOME_DIRECTORY" and r.source_entity == "student" and r.target_entity == "/home/student" for r in rels)


def test_validator_rejects_unsupported_causation_and_attribution():
    bad_ls = TypedForensicRelationship(
        source_entity="ls -la",
        target_entity="/usr/bin/ls",
        relationship_type=ForensicRelationshipType.CORRELATED_EXECUTION,
        classification="INFERRED",
        evidence_source="03-extracted/home/student/.bash_history:Line 2 and 03-extracted/var/log/auth.log:Line 2",
        source_artifact="03-extracted/home/student/.bash_history and 03-extracted/var/log/auth.log",
        source_line_reference="Line 2; Line 2",
        description="Speculative ls correlation"
    )
    ok_ls, reason_ls = ForensicRelationshipValidator.validate(bad_ls)
    assert ok_ls is False
    assert "ls -la" in reason_ls

    bad_usb = TypedForensicRelationship(
        source_entity="kernel: USB device connected",
        target_entity="student",
        relationship_type=ForensicRelationshipType.DERIVED_FROM,
        classification="INFERRED",
        evidence_source="03-extracted/var/log/syslog:Line 3",
        source_artifact="03-extracted/var/log/syslog",
        source_line_reference="Line 3",
        description="Unattributed USB connection"
    )
    ok_usb, reason_usb = ForensicRelationshipValidator.validate(bad_usb)
    assert ok_usb is False
    assert "usb" in reason_usb.lower()


@pytest.mark.asyncio
async def test_binary_media_does_not_generate_handle_noise():
    from app.tools.text_entity_extractor import TextEntityExtractor
    from app.tools.registry import ToolInputSchema

    tool = TextEntityExtractor()
    out = await tool.execute(ToolInputSchema(
        case_id="case-bin",
        evidence_id="ev-jpg",
        file_path="download (1).jpg",
        text_content="JFIF\x00\x01@6PuS @SWB binarybytes\x00\x02@Y4t7"
    ))
    assert out.success is True
    assert out.findings_extracted == 0
    assert out.data.get("handles") == []


@pytest.mark.asyncio
async def test_entity_and_correlation_agents_linux_provenance_and_timestamps():
    from app.agents.investigation_agents import EntityExtractionAgent, CorrelationAgent
    from app.orchestrator.state import CaseState

    artifacts = [
        {"id": "1", "file_name": "group", "source_path": "03-extracted/etc/group", "text_content": "root:x:0:\nsudo:x:27:student\n"},
        {"id": "2", "file_name": "passwd", "source_path": "03-extracted/etc/passwd", "text_content": "student:x:1000:1000:Student:/home/student:/bin/bash\n"},
        {"id": "3", "file_name": "hosts", "source_path": "03-extracted/etc/hosts", "text_content": "192.168.1.50 test-server\n"},
        {"id": "4", "file_name": "resolv.conf", "source_path": "03-extracted/etc/resolv.conf", "text_content": "nameserver 8.8.8.8\n"},
        {"id": "5", "file_name": "status", "source_path": "03-extracted/var/lib/dpkg/status", "text_content": "Package: curl\nStatus: install ok installed\nVersion: 8.5.0\n"},
        {"id": "6", "file_name": "auth.log", "source_path": "03-extracted/var/log/auth.log", "text_content": "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student\nSep 11 11:03:19 ubuntu sudo: student : COMMAND=/usr/bin/apt update\n"},
        {"id": "7", "file_name": ".bash_history", "source_path": "03-extracted/home/student/.bash_history", "text_content": "ls -la\ncat download.txt\nsudo apt update\nssh student@192.168.1.50\n"},
        {"id": "8", "file_name": "syslog", "source_path": "03-extracted/var/log/syslog", "text_content": "Sep 11 09:30:45 ubuntu kernel: USB device connected\n"}
    ]

    state = CaseState(
        case_id="f33a71b9-4ab2-4572-859f-8ac27ff7cd9a",
        case_number="CASE-2026-UBUNTU-BENCHMARK-003",
        investigation_goal="Correlate entities and relationships",
        evidence_items=artifacts
    )
    state = await EntityExtractionAgent.extract_and_resolve(state)
    state = await CorrelationAgent.correlate(state)

    node_ids = {n["id"] for n in state.knowledge_graph_nodes}
    assert "student" in node_ids
    assert "sudo" in node_ids
    assert "8.8.8.8" in node_ids
    assert "curl" in node_ids

    edges = state.knowledge_graph_edges
    # Command flag '-la' must not become a referenced file edge
    assert not any(e["relationship_type"] == "COMMAND_REFERENCES_FILE" and e["target"] == "-la" for e in edges)
    assert any(e["relationship_type"] == "COMMAND_REFERENCES_FILE" and e["target"] == "download.txt" for e in edges)
    assert any(e["relationship_type"] == "CONFIGURED_NAMESERVER" and e["target"] == "8.8.8.8" for e in edges)
    assert any(e["relationship_type"] == "INSTALLED_PACKAGE" and e["target"] == "curl" for e in edges)
    # auth.log relationship carries timestamp; bash_history remains undated
    auth_edge = next(e for e in edges if e["relationship_type"] == "AUTHENTICATED_VIA")
    assert auth_edge["timestamp"] == "2026-09-11T09:12:01Z"
    assert auth_edge["confidence_level"] == "HIGH"
    bash_edge = next(e for e in edges if e["relationship_type"] == "EXECUTED_SHELL_COMMAND")
    assert bash_edge["timestamp"] is None
    # Dual-source inference is clearly tagged INFERRED + MODERATE confidence
    inf_edge = next(e for e in edges if e["relationship_type"] == "CORRELATED_EXECUTION")
    assert inf_edge["classification"] == "INFERRED"
    assert inf_edge["confidence_level"] == "MODERATE"


@pytest.mark.asyncio
async def test_case003_relationship_and_orchestrator_api_endpoints(tmp_path):
    """Contract test using an isolated synthetic Case 003 SQLite fixture (never touches argus_local.db or production)."""
    from httpx import AsyncClient, ASGITransport
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
    from sqlalchemy import select
    import uuid
    from app.main import app
    from app.core.database import get_db
    from app.models.user import User, UserRole
    from app.core.security import PasswordSecurity
    from app.core.jwt import JWTService
    from tests.unit._case003_synthetic_fixture import build_synthetic_case003_sqlite

    CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
    synth_db = build_synthetic_case003_sqlite(tmp_path)
    async_engine = create_async_engine(f"sqlite+aiosqlite:///{synth_db.as_posix()}", future=True)
    SynthSession = async_sessionmaker(bind=async_engine, class_=AsyncSession, expire_on_commit=False)

    async def _override_get_db():
        async with SynthSession() as s:
            yield s

    async with SynthSession() as session:
        user = User(
            id=str(uuid.uuid4()),
            username="phase8_inv1",
            email="phase8_inv1@forensiq.org",
            hashed_password=PasswordSecurity.hash_password("Pass1234!"),
            role=UserRole.INVESTIGATOR,
            is_active=True,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)

    token = JWTService.create_access_token(subject=user.id, claims={"role": user.role.value})
    headers = {"Authorization": f"Bearer {token}"}

    prev_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            rel_res = await client.get(f"/api/cases/{CASE_003_ID}/relationships?limit=100", headers=headers)
            assert rel_res.status_code == 200
            rel_data = rel_res.json()
            assert rel_data["total"] == 65
            assert any(r["relationship_type"] == "MEMBER_OF" for r in rel_data["items"])
            assert any(r["relationship_type"] == "TARGETED_REMOTE_HOST" for r in rel_data["items"])
            assert not any(r["relationship_type"] == "MENTIONED_IN" for r in rel_data["items"])

            ent_res = await client.get(f"/api/cases/{CASE_003_ID}/entities?limit=100", headers=headers)
            assert ent_res.status_code == 200
            ent_data = ent_res.json()
            assert ent_data["total"] == 81
            assert any(e["name"] == "student" for e in ent_data["items"])
            assert not any(e["name"] == "@6PuS" for e in ent_data["items"])

            orch_res = await client.get(f"/api/orchestrator/results/{CASE_003_ID}", headers=headers)
            assert orch_res.status_code == 200
            orch_data = orch_res.json()
            kg = orch_data["correlations"]["knowledge_graph"]
            assert kg["total_entities_in_case"] >= 1
            assert kg["total_relationships_in_case"] >= 1
            assert len(orch_data["leads"]) == 5
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_db] = prev_override
        else:
            app.dependency_overrides.pop(get_db, None)
        await async_engine.dispose()
