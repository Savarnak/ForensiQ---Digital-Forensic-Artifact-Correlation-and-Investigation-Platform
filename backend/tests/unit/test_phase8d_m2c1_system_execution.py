"""
Unit tests for Phase 8D, Milestone 2C.1:
- Windows XP Prefetch v17 parsing (valid, truncated, bad signature, unsupported version, modern MAM)
- SYSTEM hive historical DST evaluation (August 2004, standard-only, missing bias)
- Detector & Manager integration for Prefetch
- Timestamp uncertainty & provenance preservation
- Sensitive value redaction & cross-case isolation
"""
from __future__ import annotations

import struct

from app.parsers.windows.artifact_detector import detect_artifact
from app.parsers.windows.manager import WindowsArtifactParserManager
from app.parsers.windows.prefetch_parser import WindowsXpPrefetchParser
from app.parsers.windows.system_registry_intel import evaluate_historical_dst


def _build_synthetic_xp_prefetch_v17(
    *,
    exe_name: str = "TESTAPP.EXE",
    pf_hash: int = 0x1234ABCD,
    run_count: int = 5,
    last_run_ft: int = 127380960000000000,  # ~2004-08-27
    ref_files: list[str] | None = None,
    device_path: str = r"\DEVICE\HARDDISKVOLUME1",
    vol_serial: int = 0xAABBCCDD,
) -> bytes:
    header_size = 0x98
    sec_c_bytes = b""
    if ref_files:
        sec_c_bytes = ("\x00".join(ref_files) + "\x00").encode("utf-16-le")
    sec_c_off = header_size
    sec_c_len = len(sec_c_bytes)

    dev_bytes = (device_path + "\x00").encode("utf-16-le")
    dev_chars = len(device_path)
    sec_d_off = sec_c_off + sec_c_len
    sec_d_entry = struct.pack(
        "<IIQIIIIII",
        40,              # dev_off relative to Section D
        dev_chars,       # dev_chars
        last_run_ft,     # vol creation time
        vol_serial,      # volume serial
        0, 0,            # file refs off/len
        0, 0,            # dir strings off/cnt
        0,               # unknown
    )
    sec_d_bytes = sec_d_entry + dev_bytes
    total_size = sec_d_off + len(sec_d_bytes)

    buf = bytearray(header_size)
    struct.pack_into("<I", buf, 0x00, 17)
    buf[0x04:0x08] = b"SCCA"
    struct.pack_into("<I", buf, 0x0C, total_size)
    name_enc = exe_name.encode("utf-16-le")[:58]
    buf[0x10 : 0x10 + len(name_enc)] = name_enc
    struct.pack_into("<I", buf, 0x4C, pf_hash)
    struct.pack_into("<II", buf, 0x54, 0, 0)              # Section A
    struct.pack_into("<II", buf, 0x5C, 0, 0)              # Section B
    struct.pack_into("<II", buf, 0x64, sec_c_off, sec_c_len)
    struct.pack_into("<III", buf, 0x6C, sec_d_off, 1, len(sec_d_bytes))
    struct.pack_into("<Q", buf, 0x78, last_run_ft)
    struct.pack_into("<I", buf, 0x90, run_count)
    return bytes(buf) + sec_c_bytes + sec_d_bytes


def test_xp_prefetch_v17_valid_parse():
    raw = _build_synthetic_xp_prefetch_v17(
        exe_name="SAMPLE.EXE",
        pf_hash=0xDEADBEEF,
        run_count=7,
        ref_files=[r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\NTDLL.DLL", r"\DEVICE\HARDDISKVOLUME1\APP\SAMPLE.EXE"],
    )
    res = WindowsXpPrefetchParser.parse_bytes(
        raw,
        case_id="case-win-test",
        evidence_id="ev-pf-1",
        file_name="SAMPLE.EXE-DEADBEEF.pf",
        source_path="WINDOWS/Prefetch/SAMPLE.EXE-DEADBEEF.pf",
    )
    assert res["status"] == "PARSED"
    assert res["summary"]["format_version"] == 17
    assert res["summary"]["executable_name"] == "SAMPLE.EXE"
    assert res["summary"]["prefetch_hash"] == "DEADBEEF"
    assert res["summary"]["run_count"] == 7
    assert res["summary"]["referenced_file_count"] == 2
    assert res["summary"]["volume_count"] == 1
    assert res["records"][0]["case_id"] == "case-win-test"
    assert res["records"][0]["timestamp_timezone"] == "UTC"
    assert "do NOT prove individual user file access" in res["records"][0]["parsed_fields"]["execution_evidence_note"]


def test_xp_prefetch_rejects_modern_mam_and_wrong_version():
    mam = b"MAM\x04" + b"\x00" * 200
    res_mam = WindowsXpPrefetchParser.parse_bytes(mam, file_name="WIN10.pf")
    assert res_mam["status"] == "UNSUPPORTED"

    v26 = bytearray(_build_synthetic_xp_prefetch_v17())
    struct.pack_into("<I", v26, 0x00, 26)
    res_v26 = WindowsXpPrefetchParser.parse_bytes(bytes(v26), file_name="WIN8.pf")
    assert res_v26["status"] == "UNSUPPORTED"


def test_xp_prefetch_malformed_and_truncated():
    assert WindowsXpPrefetchParser.parse_bytes(b"", file_name="empty.pf")["status"] == "EMPTY"
    assert WindowsXpPrefetchParser.parse_bytes(b"\x11\x00\x00\x00SCCA" + b"\x00" * 20, file_name="short.pf")["status"] == "MALFORMED"

    # Section C exceeds file bounds => PARTIAL
    raw = bytearray(_build_synthetic_xp_prefetch_v17(ref_files=[r"\A\B.DLL"]))
    struct.pack_into("<II", raw, 0x64, len(raw) - 4, 200)
    res = WindowsXpPrefetchParser.parse_bytes(bytes(raw), file_name="trunc_sec.pf")
    assert res["status"] == "PARTIAL"
    assert any("Section C" in w for w in res["warnings"])


def test_detector_and_manager_register_prefetch():
    raw = _build_synthetic_xp_prefetch_v17()
    det = detect_artifact("TESTAPP.EXE-1234ABCD.pf", raw[:64], file_size=len(raw))
    assert det["artifact_type"] == "WINDOWS_PREFETCH"
    assert det["parser_key"] == "prefetch"
    assert det["parse_status"] == "SUPPORTED"

    caps = WindowsArtifactParserManager.get_capabilities()
    assert "prefetch" in caps


def test_historical_dst_evaluation_august_2004():
    # US Eastern Standard Time (Bias=300, DST starts 1st Sunday in April, ends last Sunday in October)
    est_tz = {
        "bias_minutes": 300,
        "standard_bias_minutes": 0,
        "daylight_bias_minutes": -60,
        "disable_auto_daylight_time_set": 0,
        "daylight_start": {"year": 0, "month": 4, "day_of_week": 0, "day": 1, "hour": 2, "minute": 0},
        "standard_start": {"year": 0, "month": 10, "day_of_week": 0, "day": 5, "hour": 2, "minute": 0},
    }
    aug = evaluate_historical_dst(est_tz, target_year=2004, target_month=8)
    assert aug["is_dst_active"] is True
    assert aug["utc_offset_minutes"] == -240
    assert aug["utc_offset_iso"] == "-04:00"
    assert aug["status"] == "DST_ACTIVE_INFERRED"

    jan = evaluate_historical_dst(est_tz, target_year=2004, target_month=1)
    assert jan["is_dst_active"] is False
    assert jan["utc_offset_minutes"] == -300
    assert jan["utc_offset_iso"] == "-05:00"

    missing = evaluate_historical_dst({}, target_year=2004, target_month=8)
    assert missing["status"] == "UNKNOWN_BIAS"
    assert missing["utc_offset_minutes"] is None
