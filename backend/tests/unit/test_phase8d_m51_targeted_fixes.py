"""
Unit tests for Phase 8D, Milestone 5.1 (POST-REFERENCE improvements):
- Look@LAN irunin.ini safe variable extraction & attribution warning
- SAM 80-byte F-structure safe non-secret metadata (logon_count + last_logon_utc, zero hashes!)
- Novelty evaluator recognizes reworded known limitations (SecEvent.Evt / DNS=0)
"""
from __future__ import annotations

import struct

from app.parsers.windows.app_config_intel_parser import AppConfigIntelParser
from app.parsers.windows.sam_metadata_parser import _extract_safe_f_activity
from app.services.goal_driven_reasoning import evaluate_hypothesis_novelty


def test_lookatlan_irunin_ini_safe_extraction():
    sample = (
        "[Variables]\r\n"
        "%LANUSER%=TestUser\r\n"
        "%LANIP%=192.168.1.10\r\n"
        "%REGOWNER%=Owner Name\r\n"
        "%ISUSERNTADMIN%=TRUE\r\n"
        "%PASSWORD%=ShouldNeverAppear\r\n"
    ).encode("cp1252")
    res = AppConfigIntelParser.parse_bytes(
        sample,
        file_name="irunin.ini",
        source_path="Program Files/Look@LAN/irunin.ini",
    )
    assert res["status"] == "PARSED"
    pf = res["records"][0]["parsed_fields"]
    assert pf["lan_user"] == "TestUser"
    assert pf["lan_ip"] == "192.168.1.10"
    assert pf["registered_owner"] == "Owner Name"
    assert pf["mac_address"] is None
    assert "ShouldNeverAppear" not in str(res)


def test_sam_f_struct_safe_offsets_only():
    f_buf = bytearray(80)
    struct.pack_into("<Q", f_buf, 0x08, 127380951930000000)  # 2004-08-27 UTC
    struct.pack_into("<H", f_buf, 0x42, 7)
    meta = _extract_safe_f_activity(bytes(f_buf))
    assert meta["f_struct_validated"] is True
    assert meta["logon_count"] == 7
    assert meta["last_logon_utc"] and meta["last_logon_utc"].startswith("2004-08-27")

    assert _extract_safe_f_activity(b"\x00" * 16)["f_struct_validated"] is False


def test_novelty_evaluator_catches_reworded_known_limitations():
    nv = evaluate_hypothesis_novelty(
        hypothesis={
            "statement": "Network utility setup and cleanup.",
            "supporting_citation_ids": ["WACT-1"],
            "missing_evidence": [
                "SecEvent.Evt contains 0 records; security logs were empty or unavailable to confirm interactive login methods.",
                "PCAP capture contains 0 DNS packets; network traffic destination attribution is limited.",
            ],
        },
        existing_leads=[],
        existing_negative_findings=[
            "SecEvent.Evt contains 0 records; do NOT interpret an empty security log as proof that no activity occurred.",
            "PCAP capture contains 0 DNS packets; IP-to-domain attribution outside decoded HTTP Host headers is unsupported.",
        ],
    )
    assert nv["novelty_class"] == "EXISTING_LIMITATION_PRESERVED"
    assert nv["novel_missing_evidence_count"] == 0
    assert nv["only_existing_limitations_repeated"] is True
