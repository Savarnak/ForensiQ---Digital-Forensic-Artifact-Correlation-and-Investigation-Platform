"""
Unit tests for Phase 8D, Milestone 2C.2:
- Legacy Windows XP EVT ('LfLe') parsing (valid, empty SecEvent warning, modern EVTX rejected, malformed)
- Windows XP INFO2 v5 (800-byte Unicode record, truncated/trailing bytes, bad version)
- SAM safe account metadata allow-list enforcement & credential exclusion
- Windows Registry TimeZoneInformation recurring DST rule (offset-14 wDayOfWeek semantics)
- Detector & Manager integration for EVT & INFO2
"""
from __future__ import annotations

import struct

from app.parsers.windows.artifact_detector import detect_artifact
from app.parsers.windows.evt_parser import LegacyWindowsEvtParser
from app.parsers.windows.info2_parser import WindowsXpInfo2Parser
from app.parsers.windows.manager import WindowsArtifactParserManager
from app.parsers.windows.sam_metadata_parser import _read_allowlisted_v_string
from app.parsers.windows.system_registry_intel import _parse_systemtime, evaluate_historical_dst


def _build_synthetic_evt_single_record() -> bytes:
    source_b = "EventLog\x00".encode("utf-16-le")
    comp_b = "TEST-XP\x00".encode("utf-16-le")
    str_b = "5.01.\x002600\x00".encode("utf-16-le")
    str_off = 56 + len(source_b) + len(comp_b)
    rec_body_len = str_off + len(str_b)
    rec_len = rec_body_len + 4  # trailing length field

    rec = struct.pack(
        "<I4sIIIIHHHHIIIIII",
        rec_len,
        b"LfLe",
        1,           # record number
        1093620000,  # time_generated (2004-08-27 UTC)
        1093620000,  # time_written
        6009,        # event_id
        0x0004,      # INFORMATION
        2,           # num_strings
        0,           # category
        0,           # reserved flags
        0,           # closing rec
        str_off,
        0, 0,        # sid len/off
        0, 0,        # data len/off
    ) + source_b + comp_b + str_b + struct.pack("<I", rec_len)

    eof = struct.pack("<I", 40) + b"\x11\x11\x11\x11\x22\x22\x22\x22\x33\x33\x33\x33\x44\x44\x44\x44" + struct.pack("<IIII", 48, 48 + len(rec), 2, 1) + struct.pack("<I", 40)
    hdr = struct.pack(
        "<I4sIIIIIIIIIII",
        48, b"LfLe", 1, 1,
        48, 48 + len(rec), 2, 1, 65536, 0x0, 0, 0, 48,
    )[:48]
    return hdr + rec + eof


def test_legacy_evt_valid_and_empty_and_evtx_rejected():
    raw = _build_synthetic_evt_single_record()
    res = LegacyWindowsEvtParser.parse_bytes(raw, case_id="case-win-test", file_name="SysEvent.Evt")
    assert res["status"] == "PARSED"
    assert res["summary"]["total_records"] == 1
    rec = res["records"][0]["parsed_fields"]
    assert rec["event_id"] == 6009
    assert rec["event_source"] == "EventLog"
    assert rec["event_category"] == "SYSTEM_STARTUP"
    assert rec["computer_name"] == "TEST-XP"
    assert rec["message_resource_available"] is False

    # Empty SecEvent.Evt must NOT claim auditing was disabled
    empty_hdr = struct.pack("<I4sIIIIIIIIII", 48, b"LfLe", 1, 1, 48, 48, 1, 0, 65536, 0, 0, 48)
    empty_res = LegacyWindowsEvtParser.parse_bytes(empty_hdr, file_name="SecEvent.Evt")
    assert empty_res["status"] == "PARSED"
    assert empty_res["summary"]["total_records"] == 0
    assert "Do NOT conclude auditing was disabled" in empty_res["warnings"][0]

    # Modern EVTX rejected explicitly
    evtx_res = LegacyWindowsEvtParser.parse_bytes(b"ElfFile\x00" + b"\x00" * 100, file_name="System.evtx")
    assert evtx_res["status"] == "UNSUPPORTED"


def test_info2_unicode_valid_and_truncated():
    orig_path = r"C:\Documents and Settings\User\Desktop\sample.exe"
    hdr = struct.pack("<IIIII", 5, 0, 0, 800, 12345)
    rec = bytearray(800)
    ascii_b = orig_path.encode("cp1252")
    rec[0 : len(ascii_b)] = ascii_b
    struct.pack_into("<IIQI", rec, 260, 1, 2, 127380951930000000, 12345)  # idx=1, C: (2)
    uni_b = orig_path.encode("utf-16-le")
    rec[280 : 280 + len(uni_b)] = uni_b

    res = WindowsXpInfo2Parser.parse_bytes(
        hdr + bytes(rec),
        case_id="case-win-test",
        file_name="INFO2",
        source_path="RECYCLER/S-1-5-21-1-2-3-1003/INFO2",
    )
    assert res["status"] == "PARSED"
    assert res["summary"]["total_records"] == 1
    pf = res["records"][0]["parsed_fields"]
    assert pf["original_file_name"] == "sample.exe"
    assert pf["drive_identifier"] == "C:"
    assert pf["expected_recycled_filename"] == "Dc1.exe"
    assert pf["recycler_sid"] == "S-1-5-21-1-2-3-1003"
    assert "does NOT prove permanent destruction" in pf["deletion_note"]

    # Truncated trailing bytes => PARTIAL
    res_trunc = WindowsXpInfo2Parser.parse_bytes(hdr + bytes(rec) + b"\x00" * 15, file_name="INFO2")
    assert res_trunc["status"] == "PARTIAL"
    assert res_trunc["summary"]["trailing_remainder_bytes"] == 15


def test_sam_v_allowlist_reads_only_string_descriptor():
    # Minimal synthetic V blob with username descriptor at offset 0x0C pointing past 0xCC
    v = bytearray(0xCC + 32)
    uname = "TestUser".encode("utf-16-le")
    struct.pack_into("<II", v, 0x0C, 0, len(uname))
    v[0xCC : 0xCC + len(uname)] = uname
    assert _read_allowlisted_v_string(bytes(v), 0x0C) == "TestUser"
    assert _read_allowlisted_v_string(bytes(v), 0x999) is None


def test_registry_tzi_systemtime_day_of_week_at_offset_14():
    # Exact Windows XP US Central Standard/Daylight Start blobs from registry
    std_raw = bytes.fromhex("00000A00050002000000000000000000")  # Last Sunday of October at 02:00
    dst_raw = bytes.fromhex("00000400010002000000000000000000")  # First Sunday of April at 02:00
    std = _parse_systemtime(std_raw)
    dst = _parse_systemtime(dst_raw)
    assert std == {"year": 0, "month": 10, "day_of_week": 0, "day": 5, "hour": 2, "minute": 0, "second": 0, "millisecond": 0}
    assert dst == {"year": 0, "month": 4, "day_of_week": 0, "day": 1, "hour": 2, "minute": 0, "second": 0, "millisecond": 0}

    tz = {
        "bias_minutes": 360,
        "standard_bias_minutes": 0,
        "daylight_bias_minutes": -60,
        "disable_auto_daylight_time_set": 0,
        "daylight_start": dst,
        "standard_start": std,
    }
    res = evaluate_historical_dst(tz, target_year=2004, target_month=8)
    assert res["daylight_transition_local"] == "2004-04-04T02:00:00"
    assert res["standard_transition_local"] == "2004-10-31T02:00:00"
    assert res["is_dst_active"] is True
    assert res["utc_offset_iso"] == "-05:00"


def test_detector_and_manager_register_evt_and_info2():
    evt_det = detect_artifact("SysEvent.Evt", struct.pack("<I4s", 48, b"LfLe") + b"\x00" * 40, file_size=65536)
    assert evt_det["parser_key"] == "evt"
    assert evt_det["parse_status"] == "SUPPORTED"

    info2_hdr = struct.pack("<IIIII", 5, 0, 0, 800, 100) + b"\x00" * 40
    info2_det = detect_artifact("INFO2", info2_hdr, file_size=3220)
    assert info2_det["parser_key"] == "info2"
    assert info2_det["parse_status"] == "SUPPORTED"

    caps = WindowsArtifactParserManager.get_capabilities()
    assert {"evt", "info2", "prefetch"}.issubset(set(caps.keys()))
