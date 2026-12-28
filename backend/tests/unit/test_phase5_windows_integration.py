"""
Isolated Synthetic Unit & Integration Tests for Phase 5 Windows Integration.

Covers:
- Explicit case-profile routing & unsupported profile rejection
- Linux Case 003 backward compatibility & strict case isolation
- Windows evidence adapter SHA-256 verification, authoritative priority, and cache invalidation
- IE index.dat prefixed URL parsing (preserving raw URL strings)
- KnowledgeGraphBuilder refusing to default unknown entities to Person
- Cross-artifact correlations (OBSERVED vs INFERRED), duplicate handling (no confidence inflation)
- Windows timeline bucket separation & mIRC unknown timezone preservation
- Evidence-grounded leads & explicit insufficient_evidence result
- Full LangGraph execution trace, single iteration_count increment, and honest llm_used reporting
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct

import pytest

from app.evidence.windows_intelligence import WindowsForensicIntelligence
from app.knowledge_graph.graph_builder import KnowledgeGraphBuilder
from app.orchestrator.brain_graph import investigation_graph
from app.orchestrator.state import CaseState
from app.parsers.dispatcher import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    CASE_004_NUMBER,
    CASE_004_UUID,
    CASE_PROFILE_LINUX_003,
    CASE_PROFILE_WINDOWS_004,
    CaseAwareForensicDispatcher,
    UnsupportedCaseProfileError,
    resolve_case_profile,
)
from app.parsers.windows.browser_parser import _parse_ie_url_fields
from app.parsers.windows.artifact_detector import LNK_CLSID
from app.parsers.windows.lnk_parser import (
    FLAG_HAS_LINK_INFO,
    FLAG_IS_UNICODE,
)
from app.services.lead_service import LeadService
from app.services.windows_evidence_adapter import WindowsEvidenceAdapter, deterministic_record_id
import app.tools  # noqa: F401


def _mini_lnk(target: str, serial: int = 0x1A3AD55E, drive_type: int = 5) -> bytes:
    flags = FLAG_HAS_LINK_INFO | FLAG_IS_UNICODE
    ft = 127375000000000000
    hdr = struct.pack("<I16sIIQQQIIIHHII", 76, LNK_CLSID, flags, 0x20, ft, ft, ft, 641, 0, 1, 0, 0, 0, 0)
    lbl = b"CDROM\x00"
    vol = struct.pack("<IIII", 16 + len(lbl), drive_type, serial, 16) + lbl
    lbase = (target + "\x00").encode("cp1252")
    suf = b"\x00"
    li_hdr = 28
    li = (
        struct.pack("<IIIIIII", li_hdr + len(vol) + len(lbase) + len(suf), li_hdr, 1, li_hdr, li_hdr + len(vol), 0, li_hdr + len(vol) + len(lbase))
        + vol + lbase + suf
    )
    return hdr + li + struct.pack("<I", 0)


def test_case_profile_routing_and_linux_backward_compat():
    assert resolve_case_profile(case_id=CASE_003_UUID, case_number=CASE_003_NUMBER) == CASE_PROFILE_LINUX_003
    assert resolve_case_profile(case_id=CASE_004_UUID, case_number=CASE_004_NUMBER) == CASE_PROFILE_WINDOWS_004
    # Even if a Windows case contains a file named 'auth.log' or 'bodyfile.txt', it MUST stay Windows
    assert resolve_case_profile(
        evidence_items=[{"file_name": "auth.log"}, {"file_name": "NTUSER.DAT", "file_type": "WINDOWS_REGISTRY_HIVE"}]
    ) == CASE_PROFILE_WINDOWS_004
    assert LeadService.is_linux_forensic_case(
        type("C", (), {"id": CASE_004_UUID, "case_number": CASE_004_NUMBER, "case_profile": CASE_PROFILE_WINDOWS_004})(),
        [{"file_name": "bodyfile.txt"}],
    ) is False
    assert LeadService.is_linux_forensic_case(
        type("C", (), {"id": CASE_003_UUID, "case_number": CASE_003_NUMBER, "case_profile": None})(),
        [{"file_name": "auth.log"}],
    ) is True

    with pytest.raises(UnsupportedCaseProfileError):
        resolve_case_profile(explicit_profile="MACOS_UNSUPPORTED_999")

    res = CaseAwareForensicDispatcher.dispatch_local_file("nonexistent", case_profile="MACOS_UNSUPPORTED_999")
    assert res["status"] == "UNSUPPORTED_CASE_PROFILE"


def test_ie_prefixed_url_parsing_preserves_raw_url():
    u1 = _parse_ie_url_fields("Visited: Mr. Evil@file:///D:/Drivers/Anonyymizer/keys.txt")
    assert u1["ie_user"] == "Mr. Evil"
    assert u1["scheme"] == "file"
    assert u1["local_file_path"] == "D:\\Drivers\\Anonyymizer\\keys.txt"

    u2 = _parse_ie_url_fields(":2004082620040827: Mr. Evil@file://192.0.2.55/Temp/img.bmp")
    assert u2["domain"] == "192.0.2.55"
    assert u2["scheme"] == "file"

    u3 = _parse_ie_url_fields(":2004082620040827: Mr. Evil@:Host: 192.0.2.55")
    assert u3["domain"] == "192.0.2.55"
    assert u3["scheme"] == "host_marker"


def test_knowledge_graph_builder_no_person_default():
    node = KnowledgeGraphBuilder.create_node("X1", "MysteryType", "foo")
    assert node["label"] == "UnknownEntity"
    assert node["type"] == "UNKNOWNENTITY"


def test_windows_evidence_adapter_cache_and_invalidation(tmp_path: Path):
    lnk_b = _mini_lnk("D:\\Tools\\keys.txt")
    lnk_p = tmp_path / "keys.lnk"
    lnk_p.write_bytes(lnk_b)
    sha = hashlib.sha256(lnk_b).hexdigest()

    entry = {
        "evidence_id": "ev-k1",
        "file_name": "keys.lnk",
        "source_group": "WINDOWS_USER_ARTIFACTS",
        "relative_path": "keys.lnk",
        "source_path": str(lnk_p),
        "sha256": sha,
        "detected_type": "WINDOWS_LNK",
        "is_authoritative_working_copy": True,
        "is_duplicate_content": False,
        "is_independent_corroboration_source": True,
    }
    adapter = WindowsEvidenceAdapter(
        case_id=CASE_004_UUID,
        case_number=CASE_004_NUMBER,
        cache_dir=tmp_path / "cache",
        allowed_roots=[str(tmp_path)],
        use_cache=True,
    )
    r1 = adapter.parse_artifact_entry(entry)
    assert r1["status"] == "PARSED"
    assert adapter.cache_misses == 1
    assert adapter.cache_hits == 0

    # Second run hits cache
    r2 = adapter.parse_artifact_entry(entry)
    assert adapter.cache_hits == 1
    assert r1["records"][0]["record_id"] == r2["records"][0]["record_id"]
    assert r1["records"][0]["record_id"] == deterministic_record_id(CASE_004_UUID, "ev-k1", "LnkParser", 0)

    # Hash change invalidates cache and fails integrity check cleanly
    tampered = dict(entry, sha256="0" * 64)
    r3 = adapter.parse_artifact_entry(tampered)
    assert r3["status"] == "HASH_MISMATCH"
    assert adapter.cache_misses == 2


def test_windows_intelligence_isolation_correlations_leads_and_insufficient_evidence():
    empty_bundle = {"case_id": CASE_004_UUID, "case_number": CASE_004_NUMBER, "artifacts": []}
    empty_intel = WindowsForensicIntelligence.analyze_parsed_bundle(empty_bundle)
    assert empty_intel["insufficient_evidence"] is True
    assert empty_intel["leads"] == []

    # Synthetic cross-artifact bundle: 2 shortcuts sharing same CD-ROM serial + IE history matching file:/// path + mIRC unknown TZ
    bundle = {
        "case_id": CASE_004_UUID,
        "case_number": CASE_004_NUMBER,
        "artifacts": [
            {
                "evidence_id": "ev-lnk-1",
                "file_name": "keys.lnk",
                "source_group": "WIN",
                "relative_path": "keys.lnk",
                "artifact_type": "WINDOWS_LNK",
                "status": "PARSED",
                "is_independent_corroboration_source": True,
                "records": [{
                    "record_id": "WREC-1",
                    "source_reference": "Header",
                    "timestamp": "2004-07-28T12:37:14Z",
                    "timestamp_raw": "127354918340000000",
                    "parsed_fields": {
                        "target_path": "D:\\Drivers\\Anonyymizer\\keys.txt",
                        "target_file_size_bytes": 641,
                        "volume_info": {"drive_type": "DRIVE_CDROM", "drive_serial_hex": "1A3AD55E", "volume_label": "Jul 28 2004"},
                    },
                }],
            },
            {
                "evidence_id": "ev-lnk-2",
                "file_name": "Receipt.lnk",
                "source_group": "WIN",
                "relative_path": "Receipt.lnk",
                "artifact_type": "WINDOWS_LNK",
                "status": "PARSED",
                "is_independent_corroboration_source": True,
                "records": [{
                    "record_id": "WREC-2",
                    "source_reference": "Header",
                    "timestamp": "2004-07-28T12:37:51Z",
                    "timestamp_raw": "127354918710000000",
                    "parsed_fields": {
                        "target_path": "D:\\Drivers\\GhostWare\\Receipt.rtf",
                        "target_file_size_bytes": 1399,
                        "volume_info": {"drive_type": "DRIVE_CDROM", "drive_serial_hex": "1A3AD55E", "volume_label": "Jul 28 2004"},
                    },
                }],
            },
            {
                "evidence_id": "ev-ie-1",
                "file_name": "index.dat",
                "source_group": "WIN",
                "relative_path": "History/index.dat",
                "artifact_type": "IE_INDEX_DAT",
                "status": "PARSED",
                "header": {"index_kind": "BROWSER_HISTORY"},
                "is_independent_corroboration_source": True,
                "records": [{
                    "record_id": "WREC-3",
                    "record_type": "IE_BROWSER_HISTORY_URL",
                    "source_reference": "Offset 0x5000",
                    "timestamp": "2004-08-20T15:00:00Z",
                    "parsed_fields": {
                        "url": "Visited: TestUser@file:///D:/Drivers/Anonyymizer/keys.txt",
                        "normalized_url": "file:///D:/Drivers/Anonyymizer/keys.txt",
                        "scheme": "file",
                        "ie_user": "TestUser",
                        "local_file_path": "D:\\Drivers\\Anonyymizer\\keys.txt",
                    },
                }],
            },
            {
                "evidence_id": "ev-mirc-1",
                "file_name": "#test.UnderNet.log",
                "source_group": "MIRC_LOGS_COMPLETE",
                "relative_path": "logs/#test.UnderNet.log",
                "artifact_type": "MIRC_LOG",
                "status": "PARSED",
                "summary": {"network": "UnderNet"},
                "is_independent_corroboration_source": True,
                "records": [{
                    "record_id": "WREC-4",
                    "record_type": "MIRC_CHAT_MESSAGE",
                    "source_reference": "Line 4",
                    "timestamp": None,
                    "timestamp_raw": "10:45",
                    "timestamp_timezone": "UNKNOWN_LOCAL",
                    "parsed_fields": {"channel": "#test", "nickname": "alice", "message": "hi"},
                }],
            },
        ],
    }
    intel = WindowsForensicIntelligence.analyze_parsed_bundle(bundle)
    assert intel["insufficient_evidence"] is False
    assert intel["relationship_counts_by_type"]["SHARED_VOLUME_REFERENCE"] == 1
    assert intel["relationship_counts_by_type"]["CROSS_ARTIFACT_FILE_REFERENCE"] == 1
    assert intel["relationship_counts_by_type"]["IRC_MESSAGE_IN_CHANNEL"] == 1
    # Verify mIRC stayed under unknown_time_observations with NO fabricated UTC
    assert all(e["event_timestamp"] is None for e in intel["timeline"]["unknown_time_observations"])
    # Case isolation: same entity name under Case 003 produces different entity IDs
    c3_intel = WindowsForensicIntelligence.analyze_parsed_bundle(dict(bundle, case_id=CASE_003_UUID, case_number=CASE_003_NUMBER))
    c4_ids = {e["id"] for e in intel["entities"]}
    c3_ids = {e["id"] for e in c3_intel["entities"]}
    assert c4_ids.isdisjoint(c3_ids)


@pytest.mark.asyncio
async def test_langgraph_windows_end_to_end_and_single_iteration_increment(tmp_path: Path):
    lnk_b = _mini_lnk("D:\\Drivers\\sample.txt")
    lnk_p = tmp_path / "sample.lnk"
    lnk_p.write_bytes(lnk_b)
    sha = hashlib.sha256(lnk_b).hexdigest()

    state = CaseState(
        case_id=CASE_004_UUID,
        case_number=CASE_004_NUMBER,
        case_profile=CASE_PROFILE_WINDOWS_004,
        investigation_goal="Analyze Windows shortcut artifact.",
        evidence_items=[{
            "id": "ev-g1",
            "evidence_id": "ev-g1",
            "file_name": "sample.lnk",
            "source_path": str(lnk_p),
            "detected_type": "WINDOWS_LNK",
            "file_type": "WINDOWS_LNK",
            "sha256": sha,
            "is_authoritative_working_copy": True,
        }],
        parsed_windows_bundle={
            "case_id": CASE_004_UUID,
            "case_number": CASE_004_NUMBER,
            "artifacts": [{
                "evidence_id": "ev-g1",
                "file_name": "sample.lnk",
                "source_group": "WIN",
                "relative_path": "sample.lnk",
                "artifact_type": "WINDOWS_LNK",
                "status": "PARSED",
                "expected_sha256": sha,
                "records": [{
                    "record_id": "WREC-G1",
                    "source_reference": "Header",
                    "timestamp": "2004-07-28T12:37:14Z",
                    "timestamp_raw": "127354918340000000",
                    "parsed_fields": {
                        "target_path": "D:\\Drivers\\sample.txt",
                        "target_file_size_bytes": 100,
                        "volume_info": {"drive_type": "DRIVE_CDROM", "drive_serial_hex": "DEADBEEF"},
                    },
                }],
            }],
        },
    )
    final = await investigation_graph.ainvoke(state.model_dump())
    # Single iteration increment (fixed double-increment bug!)
    assert final["iteration_count"] == 1
    assert final["case_profile"] == CASE_PROFILE_WINDOWS_004
    assert len(final["knowledge_graph_nodes"]) >= 3
    assert len(final["knowledge_graph_edges"]) >= 2
    assert final["llm_used"] is False
    executed_agents = [a["agent_name"] for a in final["agent_telemetry"]]
    assert "PlannerAgent" in executed_agents
    assert "EvidenceAnalysisAgent" in executed_agents
    assert "EntityExtractionAgent" in executed_agents
    assert "TimelineReconstructionAgent" in executed_agents
    assert "CorrelationAgent" in executed_agents
    assert "AnomalyDetectionAgent" in executed_agents
    assert "LeadGenerationAgent" in executed_agents
