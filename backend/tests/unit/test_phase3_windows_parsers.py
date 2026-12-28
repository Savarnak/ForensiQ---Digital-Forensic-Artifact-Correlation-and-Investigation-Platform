"""
Isolated Synthetic Unit Tests for Phase 3 Windows Forensic Parsers & Local Binary Access.

All tests use synthetic in-memory / tmp_path fixtures and NEVER touch real SCHARDT
evidence, argus_local.db, production Neon PostgreSQL, or S3.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import struct
import uuid

import pytest

from app.evidence.normalized_event import NormalizedForensicEvent
from app.parsers.windows import filetime_to_timestamp_info
from app.parsers.windows.artifact_detector import (
    IE_INDEX_DAT_MAGIC,
    LNK_CLSID,
    LNK_MAGIC,
    OE_DBX_MAGIC,
    PCAP_LE_MAGIC,
    REGF_MAGIC,
    detect_artifact,
)
from app.parsers.windows.lnk_parser import (
    FLAG_HAS_ARGUMENTS,
    FLAG_HAS_LINK_INFO,
    FLAG_HAS_RELATIVE_PATH,
    FLAG_HAS_WORKING_DIR,
    FLAG_IS_UNICODE,
    LnkParser,
)
from app.parsers.windows.manager import WindowsArtifactParserManager
from app.parsers.windows.mirc_parser import MircLogParser
from app.parsers.windows.pcap_parser import PcapParser
from app.services.evidence_service import EvidenceService


def _build_synthetic_lnk(
    target_path: str = "C:\\Tools\\example.exe",
    common_suffix: str = "",
    relative_path: str = "..\\Tools\\example.exe",
    working_dir: str = "C:\\Tools",
    arguments: str = "-v --dry-run",
    file_size: int = 4096,
    write_ft: int = 127375000000000000,  # 2004-08-20 range
    machine_id: str = "TEST-HOST",
) -> bytes:
    """Constructs a valid synthetic MS-SHLLINK binary matching the official spec."""
    flags = (
        FLAG_HAS_LINK_INFO
        | FLAG_HAS_RELATIVE_PATH
        | FLAG_HAS_WORKING_DIR
        | FLAG_HAS_ARGUMENTS
        | FLAG_IS_UNICODE
    )
    header = struct.pack(
        "<I16sIIQQQIIIHHII",
        76,
        LNK_CLSID,
        flags,
        0x20,
        write_ft,
        write_ft,
        write_ft,
        file_size,
        0,
        1,
        0,
        0,
        0,
        0,
    )

    # LinkInfo (VolumeID + LocalBasePath + CommonPathSuffix)
    vol_label = b"DISK1\x00"
    vol_id_size = 16 + len(vol_label)
    vol_id = struct.pack("<IIII", vol_id_size, 3, 0x1234ABCD, 16) + vol_label

    local_base_b = (target_path + "\x00").encode("cp1252")
    suffix_b = (common_suffix + "\x00").encode("cp1252")
    li_hdr_size = 28
    vol_id_off = li_hdr_size
    local_base_off = vol_id_off + len(vol_id)
    suffix_off = local_base_off + len(local_base_b)
    li_size = suffix_off + len(suffix_b)
    link_info = (
        struct.pack("<IIIIIII", li_size, li_hdr_size, 0x0001, vol_id_off, local_base_off, 0, suffix_off)
        + vol_id
        + local_base_b
        + suffix_b
    )

    def _str_data(s: str) -> bytes:
        return struct.pack("<H", len(s)) + s.encode("utf-16-le")

    sdata = _str_data(relative_path) + _str_data(working_dir) + _str_data(arguments)

    # TrackerDataBlock (96 bytes total)
    mach_b = machine_id.encode("ascii").ljust(16, b"\x00")[:16]
    droid = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    tracker = struct.pack("<IIII", 96, 0xA0000003, 88, 0) + mach_b + droid + droid + droid + droid
    terminal = struct.pack("<I", 0)
    return header + link_info + sdata + tracker + terminal


def _build_synthetic_pcap() -> bytes:
    """Builds a classic LE PCAP v2.4 Ethernet capture with TCP, UDP, and a truncated packet."""
    ghdr = PCAP_LE_MAGIC + struct.pack("<HHiiii", 2, 4, 0, 0, 65535, 1)

    def _eth_ipv4(src_ip: str, dst_ip: str, proto: int, l4: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        src_b = bytes(int(x) for x in src_ip.split("."))
        dst_b = bytes(int(x) for x in dst_ip.split("."))
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, src_b, dst_b)
        return eth + ip + l4

    tcp_syn = struct.pack("!HHLLBBHHH", 1045, 6667, 1, 0, 0x50, 0x02, 8192, 0, 0)
    pkt1 = _eth_ipv4("192.0.2.10", "198.51.100.20", 6, tcp_syn)
    pkt1_hdr = struct.pack("<IIII", 1093000000, 123456, len(pkt1), len(pkt1))

    udp_dns = struct.pack("!HHHH", 50000, 53, 8, 0)
    pkt2 = _eth_ipv4("192.0.2.10", "192.0.2.1", 17, udp_dns)
    pkt2_hdr = struct.pack("<IIII", 1093000005, 654321, len(pkt2), len(pkt2))

    # Truncated packet (declares 100 bytes, provides 10)
    pkt3_hdr = struct.pack("<IIII", 1093000010, 0, 100, 100)
    pkt3_partial = b"\x00" * 10
    return ghdr + pkt1_hdr + pkt1 + pkt2_hdr + pkt2 + pkt3_hdr + pkt3_partial


def test_filetime_conversion_and_unset_values():
    zero = filetime_to_timestamp_info(0)
    assert zero["timestamp_utc"] is None
    assert zero["timestamp_precision"] == "NONE"

    valid = filetime_to_timestamp_info(127375000000000000)
    assert valid["timestamp_utc"].startswith("2004-08-")
    assert valid["timestamp_timezone"] == "UTC"
    assert valid["timestamp_precision"] == "MICROSECOND"

    oob = filetime_to_timestamp_info(-5)
    assert oob["timestamp_utc"] is None
    assert oob["is_timestamp_ambiguous"] is True


def test_artifact_detector_signatures_and_statuses():
    # Registry hive vs recovery log
    hive = detect_artifact("NTUSER.DAT", REGF_MAGIC + b"\x00" * 40, file_size=4096)
    assert hive["artifact_type"] == "WINDOWS_REGISTRY_HIVE"
    assert hive["parser_key"] == "registry"
    assert hive["parse_status"] == "SUPPORTED"

    tx = detect_artifact("ntuser.dat.LOG", REGF_MAGIC + b"\x00" * 40, file_size=1024)
    assert tx["artifact_type"] == "WINDOWS_REGISTRY_TX_LOG"
    assert tx["parser_key"] == "registry"
    assert tx["parse_status"] == "SUPPORTED"

    # Signature mismatch (HTML served with .gif extension) vs malformed .lnk
    mismatch = detect_artifact("fpcount[1].gif", b"<!DOCTYPE HTML><html></html>", file_size=737)
    assert mismatch["artifact_type"] == "SIGNATURE_MISMATCH_HTML_AS_IMAGE"
    assert mismatch["parse_status"] == "SIGNATURE_MISMATCH"

    mal_lnk = detect_artifact("broken.lnk", b"BAD_BYTES", file_size=9)
    assert mal_lnk["parse_status"] == "MALFORMED"

    # Quarantined PE
    exe = detect_artifact("GLFE.tmp", b"MZ\x90\x00" + b"\x00" * 30, file_size=9728)
    assert exe["parse_status"] == "QUARANTINED_EXECUTABLE"
    assert exe["is_executable"] is True

    # Trivial WAV template
    wav = detect_artifact("sndrec.wav", b"RIFF\x32\x00\x00\x00WAVEfmt " + b"\x00" * 42, file_size=58, source_path="Templates/sndrec.wav")
    assert wav["parse_status"] == "TRIVIAL_TEMPLATE"

    # Extensionless PCAP
    pcap = detect_artifact("interception", _build_synthetic_pcap()[:64], file_size=173372)
    assert pcap["artifact_type"] == "PCAP_CAPTURE"
    assert pcap["parser_key"] == "pcap"
    assert pcap["parse_status"] == "SUPPORTED"

    # DBX & index.dat
    assert detect_artifact("Inbox.dbx", OE_DBX_MAGIC + b"\x00" * 20, file_size=4096)["artifact_type"] == "OUTLOOK_EXPRESS_DBX"
    assert detect_artifact("index.dat", IE_INDEX_DAT_MAGIC + b" 5.2\x00", file_size=32768)["artifact_type"] == "IE_INDEX_DAT"


def test_mirc_parser_preserves_unknown_timezone_and_handles_rollover():
    sample = "\n".join([
        "Session Start: Fri Aug 20 23:58:00 2004",
        "Session Ident: #testchan",
        "[23:58] * Now talking in #testchan",
        "[23:59] * alice (a@example.net) has joined #testchan",
        "[23:59] <@alice> hello \x0304world\x0f",
        "[00:02] * alice is now known as alice_away",
        "[00:03] * alice_away (a@example.net) has left #testchan (bye)",
        "[00:04] * bob (b@example.net) Quit (Ping timeout)",
        "Session Close: Sat Aug 21 00:05:00 2004",
    ])
    res = MircLogParser.parse_text(
        sample,
        case_id="test-case",
        evidence_id="ev-mirc",
        file_name="#testchan.UnderNet.log",
        source_path="logs/#testchan.UnderNet.log",
        evidence_sha256="abc123",
        is_duplicate_source=True,
        is_independent_corroboration_source=False,
    )
    assert res["status"] == "PARSED"
    assert res["summary"]["network"] == "UnderNet"
    assert "#testchan" in res["summary"]["channels"]
    assert res["summary"]["sessions"] == 1
    assert res["summary"]["messages"] == 1

    # Verify unknown timezone preserved (never fabricated as UTC!)
    for rec in res["records"]:
        assert rec["timestamp"] is None
        assert rec["timestamp_timezone"] in ("UNKNOWN_LOCAL", "NONE")
        assert rec["is_duplicate_source"] is True
        assert rec["is_independent_corroboration_source"] is False

    # Verify midnight rollover inferred
    nick_rec = next(r for r in res["records"] if r["record_type"] == "MIRC_NICK_CHANGE")
    assert nick_rec["parsed_fields"]["local_timestamp_inferred"] == "2004-08-21T00:02:00"
    assert any("rollover" in w.lower() for w in nick_rec["warnings"])


def test_lnk_parser_extracts_fields_and_handles_empty_and_malformed():
    raw_lnk = _build_synthetic_lnk()
    res = LnkParser.parse_bytes(
        raw_lnk,
        case_id="test-case",
        evidence_id="ev-lnk",
        file_name="example.lnk",
        source_path="Desktop/example.lnk",
        evidence_sha256="deadbeef",
    )
    assert res["status"] == "PARSED"
    f = res["records"][0]["parsed_fields"]
    assert f["target_path"] == "C:\\Tools\\example.exe"
    assert f["relative_path"] == "..\\Tools\\example.exe"
    assert f["working_directory"] == "C:\\Tools"
    assert f["command_line_arguments"] == "-v --dry-run"
    assert f["target_file_size_bytes"] == 4096
    assert f["volume_info"]["volume_label"] == "DISK1"
    assert f["tracker_machine_id"] == "TEST-HOST"
    assert "does NOT prove" in f["execution_interpretation_notice"]
    assert res["records"][0]["timestamp_source"] == "LNK_EMBEDDED_TARGET_WRITE_TIME"

    # Empty .lnk (channels.lnk pattern)
    empty = LnkParser.parse_bytes(b"", file_name="channels.lnk", source_path="channels.lnk")
    assert empty["status"] == "EMPTY"
    assert empty["records"] == []

    # Truncated / malformed .lnk
    bad = LnkParser.parse_bytes(b"INVALID", file_name="bad.lnk", source_path="bad.lnk")
    assert bad["status"] == "MALFORMED"


def test_pcap_parser_streaming_conversations_and_truncation():
    raw_pcap = _build_synthetic_pcap()
    res = PcapParser.parse_stream(
        io.BytesIO(raw_pcap),
        case_id="test-case",
        evidence_id="ev-pcap",
        source_path="interception",
        evidence_sha256="cafebabe",
        max_packet_records=2,
    )
    assert res["status"] == "PARSED_WITH_WARNINGS"
    assert res["header"]["version"] == "2.4"
    assert res["header"]["linktype_name"] == "ETHERNET"
    assert res["summary"]["packet_count"] == 3
    assert res["summary"]["truncated_packets"] == 1
    assert res["summary"]["records_capped"] is True
    assert len(res["records"]) == 2
    assert res["records"][0]["parsed_fields"]["src_ip"] == "192.0.2.10"
    assert res["records"][0]["parsed_fields"]["dst_port"] == 6667
    assert res["records"][0]["parsed_fields"]["tcp_flags"] == "SYN"
    assert res["records"][0]["parsed_fields"]["byte_offset"] == 24
    assert res["records"][1]["parsed_fields"]["transport_protocol"] == "UDP"
    assert res["summary"]["unique_conversations"] >= 2


def test_binary_evidence_service_security_and_manager(tmp_path: Path):
    lnk_bytes = _build_synthetic_lnk()
    lnk_path = tmp_path / "shortcut.lnk"
    lnk_path.write_bytes(lnk_bytes)
    good_sha = hashlib.sha256(lnk_bytes).hexdigest()

    # Valid read
    data, meta = EvidenceService.read_binary_artifact(
        {"file_path": str(lnk_path), "file_name": "shortcut.lnk", "hash_sha256": good_sha},
        allowed_roots=[str(tmp_path)],
    )
    assert data == lnk_bytes
    assert meta["status"] == "OK"
    assert meta["hash_verified"] is True

    # Hash mismatch rejected
    bad_data, bad_meta = EvidenceService.read_binary_artifact(
        {"file_path": str(lnk_path), "file_name": "shortcut.lnk", "hash_sha256": "0" * 64},
        allowed_roots=[str(tmp_path)],
    )
    assert bad_data is None
    assert bad_meta["status"] == "HASH_MISMATCH"

    # Bounded max_bytes guard
    cap_data, cap_meta = EvidenceService.read_binary_artifact(
        {"file_path": str(lnk_path), "file_name": "shortcut.lnk"},
        max_bytes=16,
        allowed_roots=[str(tmp_path)],
    )
    assert cap_data is None
    assert cap_meta["status"] == "TOO_LARGE_FOR_MEMORY_READ"

    # Path traversal rejected
    trav_data, trav_meta = EvidenceService.read_binary_artifact(
        {"file_path": str(tmp_path / ".." / "shortcut.lnk"), "file_name": "shortcut.lnk"},
        allowed_roots=[str(tmp_path)],
    )
    assert trav_data is None
    assert trav_meta["status"] == "UNSAFE_PATH"

    # Manager dispatch + NormalizedForensicEvent compatibility
    parsed = WindowsArtifactParserManager.parse_local_file(
        str(lnk_path),
        case_id="case-004-test",
        evidence_id="ev-001",
        file_name="shortcut.lnk",
        source_path="Desktop/shortcut.lnk",
        expected_sha256=good_sha,
        allowed_roots=[str(tmp_path)],
    )
    assert parsed["status"] == "PARSED"
    ev_dict = WindowsArtifactParserManager.to_normalized_event_dict(parsed["records"][0])
    evt = NormalizedForensicEvent(**ev_dict)
    assert evt.event_type == "WINDOWS_LNK_SHORTCUT"
    assert evt.category == "SHORTCUT_METADATA"
