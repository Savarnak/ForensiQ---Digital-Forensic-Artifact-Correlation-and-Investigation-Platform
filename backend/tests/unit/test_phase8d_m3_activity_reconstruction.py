"""
Unit tests for Phase 8D, Milestone 3:
- Exact identifier correlation (Message-ID, SID, installer/Prefetch)
- False-positive exclusions (vendor default lists, backup DBs, downloaded newsgroup content)
- Insufficient evidence handling (no forced hypotheses)
- Lead traceability (explicit evidence_ids, record_ids, relationship_ids, human review status)
- Deterministic output
- LangGraph reconstruct_activities_node respects Case 003 isolation
"""
from __future__ import annotations

import asyncio

from app.evidence.windows_activity_reconstruction import build_activity_reconstruction_bundle
from app.orchestrator.brain_graph import reconstruct_activities_node
from app.orchestrator.state import CaseState


def test_empty_inputs_return_insufficient_evidence():
    res = build_activity_reconstruction_bundle(case_id="case-empty")
    assert res["insufficient_evidence"] is True
    assert res["hypotheses_count"] == 0
    assert res["leads_count"] == 0


def test_exact_id_correlations_and_false_positive_exclusions():
    inputs = dict(
        case_id="case-win-m3",
        sam_meta={
            "evidence_id": "EV-SAM",
            "accounts": [{"rid": 1003, "account_name": "TestAcct", "account_sid": "S-1-5-21-1-2-3-1003"}],
        },
        info2_records=[{
            "evidence_id": "EV-INFO2",
            "original_source_path": "RECYCLER/S-1-5-21-1-2-3-1003/INFO2",
            "source_reference": "INFO2@0x14",
            "timestamp": "2004-08-27T15:12:30Z",
            "timestamp_raw": "123",
            "parsed_fields": {
                "original_file_name": "setup.exe",
                "original_full_path": r"C:\Desktop\setup.exe",
                "recycler_sid": "S-1-5-21-1-2-3-1003",
            },
        }],
        install_log_records=[{
            "evidence_id": "EV-INST",
            "original_source_path": "INSTALL.LOG",
            "source_reference": "INSTALL.LOG:1",
            "parsed_fields": {
                "log_format": "WISE_INSTALLER_LOG",
                "application_title": "TestApp",
                "source_installer_path": r"D:\setup.exe",
                "install_timestamp_raw": "08/20/2004 10:05",
            },
        }],
        prefetch_records=[{
            "evidence_id": "EV-PF",
            "original_source_path": "SETUP.EXE-12345678.pf",
            "source_reference": "SETUP.EXE-12345678.pf@0x00",
            "timestamp": "2004-08-20T15:05:52Z",
            "timestamp_raw": "456",
            "parsed_fields": {"executable_name": "SETUP.EXE", "prefetch_filename": "SETUP.EXE-12345678.pf", "run_count": 1},
        }],
        agent_records=[
            {
                "evidence_id": "EV-AG-BAK",
                "original_source_path": "GRPDAT.BAK",
                "source_reference": "GRPDAT.BAK:1",
                "is_duplicate_source": True,
                "parsed_fields": {},
            },
            {
                "evidence_id": "EV-AG-1",
                "original_source_path": "00000152.DAT",
                "source_reference": "00000152.DAT@0x10",
                "is_duplicate_source": False,
                "parsed_fields": {
                    "message_id": "<shared@example.net>",
                    "subject": "Sample",
                    "newsgroups": ["alt.test"],
                    "message_origin_class": "DOWNLOADED_NEWSGROUP_CONTENT",
                },
            },
        ],
        dbx_records=[{
            "evidence_id": "EV-DBX-1",
            "original_source_path": "alt.test.dbx",
            "source_reference": "alt.test.dbx@0x20",
            "timestamp": "2004-08-20T12:00:00Z",
            "parsed_fields": {"message_id": "<shared@example.net>", "subject": "Sample", "newsgroups": "alt.test"},
        }],
        app_config_records=[{
            "original_source_path": "servers.dat",
            "parsed_fields": {"is_user_connection_history": False, "note": "Vendor default"},
        }],
    )
    r1 = build_activity_reconstruction_bundle(**inputs)
    r2 = build_activity_reconstruction_bundle(**inputs)

    # Determinism check + Task 6 Finding vs Lead separation
    assert [l["lead_id"] for l in r1["leads"]] == [l["lead_id"] for l in r2["leads"]]
    assert r1["chains_count"] == 3
    assert r1["supporting_findings_count"] == 2  # Exact SID match & shared downloaded newsgroup messages
    assert r1["leads_count"] == 1                # Multi-source install/exec/cleanup lifecycle
    assert r1["relationships_by_status"]["OBSERVED_EXACT_IDENTIFIER"] == 2
    assert r1["relationships_by_status"]["INFERRED_FILENAME_MATCH"] == 2
    assert all(l["human_review_status"] == "PENDING_REVIEW" for l in r1["leads"])
    assert all(len(l["supporting_relationship_ids"]) >= 1 for l in r1["leads"])
    assert all(len(l["supporting_activity_ids"]) >= 1 for l in r1["leads"])

    # False-positive exclusions recorded
    rules = {e["rule"] for e in r1["false_positive_exclusions"]}
    assert "VENDOR_DEFAULT_SERVER_LIST_EXCLUDED" in rules
    assert "BACKUP_DATABASE_NOT_INDEPENDENT" in rules
    assert "DOWNLOADED_NEWSGROUP_NOT_USER_AUTHORED" in rules


def test_langgraph_node_isolates_case_003():
    linux_state = CaseState(
        case_id="f33a71b9-4ab2-4572-859f-8ac27ff7cd9a",
        case_number="CASE-2026-UBUNTU-BENCHMARK-003",
        case_profile="LINUX_BENCHMARK_003",
        investigation_goal="Linux check",
        proposed_leads=[{"lead_id": "LINUX-LEAD-1"}],
    )
    out = asyncio.run(reconstruct_activities_node(linux_state))
    assert out.proposed_leads == [{"lead_id": "LINUX-LEAD-1"}]
    assert out.activity_chains == []
