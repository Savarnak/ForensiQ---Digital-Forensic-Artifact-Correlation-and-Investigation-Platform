"""
Unit tests for Phase 8D Milestone 2A — Deep Evidence Intelligence.

Validates:
- Registry UserAssist ROT-13 + XP binary blob decoding, RecentDocs UTF-16LE,
  LastVisitedMRU UTF-16LE decoding.
- PCAP L7 HTTP request/Host extraction with credential & query-token redaction,
  and DNS query / A-record answer decoding.
- Deep evidence enrichment across Registry, DBX, mIRC, Browser, and PCAP L7:
  * Preserves UNKNOWN_LOCAL on mIRC.
  * Distinguishes newsgroup content from authored email.
  * Separates ad/tracker & embedded resources from primary navigation.
  * Produces cross-artifact correlations with full provenance.
"""
from __future__ import annotations

import io
from pathlib import Path
import struct
import sys

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.evidence.windows_deep_enrichment import build_deep_evidence_intelligence
from app.parsers.windows.pcap_parser import PcapParser
from app.parsers.windows.registry_parser import (
    _decode_userassist_xp_blob,
    _decode_utf16_null_strings,
)


def _build_eth_ipv4_tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 4096, 0, 0)
    total_len = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, 6, 0, src_ip, dst_ip)
    return eth + ip + tcp + payload


def _build_eth_ipv4_udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total_len = 20 + len(udp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 2, 0, 64, 17, 0, src_ip, dst_ip)
    return eth + ip + udp + payload


def _wrap_pcap(frames: list[bytes]) -> io.BytesIO:
    buf = io.BytesIO()
    buf.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, fr in enumerate(frames):
        buf.write(struct.pack("<IIII", 1700000000 + i, 500, len(fr), len(fr)))
        buf.write(fr)
    buf.seek(0)
    return buf


def test_registry_binary_decoders() -> None:
    raw_doc = "keys.txt\x00@2\x00\x00".encode("utf-16-le")
    assert _decode_utf16_null_strings(raw_doc)[0] == "keys.txt"

    raw_mru = "Explorer.EXE\x00C:\\Drivers\\GhostWare\x00".encode("utf-16-le")
    strs = _decode_utf16_null_strings(raw_mru)
    assert strs[0] == "Explorer.EXE"
    assert strs[1] == "C:\\Drivers\\GhostWare"

    xp_blob = struct.pack("<IIQ", 1, 9, 127379000000000000)
    ua = _decode_userassist_xp_blob(xp_blob)
    assert ua["estimated_run_count"] == 4
    assert ua["last_exec_utc"].endswith("Z")


def test_pcap_l7_http_redaction_and_dns_decoding() -> None:
    http_payload = (
        b"GET /login?user=alice&password=supersecret&token=abc123 HTTP/1.1\r\n"
        b"Host: www.example.org\r\n"
        b"Authorization: Bearer topsecret\r\n"
        b"Cookie: sid=xyz\r\n\r\n"
    )
    http_frame = _build_eth_ipv4_tcp(b"\xc0\xa8\x01\x0a", b"\x01\x02\x03\x04", 1234, 80, http_payload)

    # DNS response for www.example.org -> 1.2.3.4
    qname = b"\x03www\x07example\x03org\x00"
    dns_payload = (
        struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        + qname + struct.pack("!HH", 1, 1)
        + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"
    )
    dns_frame = _build_eth_ipv4_udp(b"\x08\x08\x08\x08", b"\xc0\xa8\x01\x0a", 53, 5555, dns_payload)

    res = PcapParser.parse_stream(_wrap_pcap([http_frame, dns_frame]), case_id="c1", evidence_id="ev-p", source_path="cap.pcap")
    assert res["summary"]["http_requests_count"] == 1
    assert res["summary"]["dns_events_count"] == 1
    req = res["http_events"][0]
    assert req["host"] == "www.example.org"
    assert "supersecret" not in req["url"]
    assert "abc123" not in req["url"]
    assert "<REDACTED>" in req["url"]
    assert res["dns_events"][0]["answers"][0]["ip"] == "1.2.3.4"


def test_deep_enrichment_cross_artifact_and_forensic_guards() -> None:
    artifacts = [
        {
            "evidence_id": "ev-reg",
            "artifact_type": "WINDOWS_REGISTRY_HIVE",
            "file_name": "NTUSER.DAT",
            "source_group": "WIN",
            "relative_path": "NTUSER.DAT",
            "parser_version": "1.0.0",
            "records": [
                {
                    "record_type": "REGISTRY_VALUE",
                    "source_reference": "RecentDocs\\0",
                    "parsed_fields": {
                        "category": "RECENT_DOCS",
                        "key_path": "Software\\Explorer\\RecentDocs",
                        "value_name": "0",
                        "value_data": {"hex_preview": "keys.txt\x00".encode("utf-16-le").hex().upper()},
                    },
                },
                {
                    "record_type": "REGISTRY_VALUE",
                    "source_reference": "RunMRU\\a",
                    "parsed_fields": {
                        "category": "RUN_OR_RUN_MRU",
                        "key_path": "Software\\Explorer\\RunMRU",
                        "value_name": "a",
                        "value_data": "www.example.org\\1",
                    },
                },
            ],
        },
        {
            "evidence_id": "ev-lnk",
            "artifact_type": "WINDOWS_LNK",
            "file_name": "keys.lnk",
            "source_group": "WIN",
            "relative_path": "keys.lnk",
            "parser_version": "1.0.0",
            "records": [
                {
                    "source_reference": "Header",
                    "timestamp": "2004-08-20T10:00:00Z",
                    "parsed_fields": {"target_path": "D:\\Drivers\\keys.txt"},
                }
            ],
        },
        {
            "evidence_id": "ev-mirc",
            "artifact_type": "MIRC_LOG",
            "file_name": "#test.log",
            "source_group": "MIRC",
            "relative_path": "#test.log",
            "parser_version": "1.0.0",
            "summary": {"network": "UnderNet"},
            "records": [
                {
                    "record_type": "MIRC_CHAT_MESSAGE",
                    "timestamp_raw": "10:52",
                    "source_reference": "Line 1",
                    "parsed_fields": {
                        "channel_or_ident": "#test",
                        "nickname": "alice",
                        "message": "Check http://www.example.org/info and dcc send keys.txt",
                    },
                }
            ],
        },
        {
            "evidence_id": "ev-dbx",
            "artifact_type": "OUTLOOK_EXPRESS_DBX",
            "file_name": "alt.2600.dbx",
            "source_group": "WIN",
            "relative_path": "alt.2600.dbx",
            "parser_version": "1.0.0",
            "header": {"store_kind": "NEWSGROUP_STORE"},
            "records": [
                {
                    "record_type": "DBX_NEWSGROUP_MESSAGE",
                    "source_reference": "Offset 100",
                    "parsed_fields": {
                        "subject": "Question about Cain and Ethereal",
                        "sender": "poster@example.net",
                        "newsgroups": "alt.2600",
                    },
                }
            ],
        },
        {
            "evidence_id": "ev-ie",
            "artifact_type": "IE_INDEX_DAT",
            "file_name": "index.dat",
            "source_group": "WIN",
            "relative_path": "History/index.dat",
            "parser_version": "1.0.0",
            "header": {"index_kind": "BROWSER_HISTORY"},
            "records": [
                {
                    "source_reference": "Offset 200",
                    "timestamp": "2004-08-20T12:00:00Z",
                    "parsed_fields": {
                        "url": "http://www.example.org/",
                        "normalized_url": "http://www.example.org/",
                        "domain": "www.example.org",
                    },
                },
                {
                    "source_reference": "Offset 300",
                    "timestamp": "2004-08-20T12:01:00Z",
                    "parsed_fields": {
                        "url": "http://ad.doubleclick.net/pixel.gif",
                        "normalized_url": "http://ad.doubleclick.net/pixel.gif",
                        "domain": "ad.doubleclick.net",
                    },
                },
            ],
        },
    ]

    di = build_deep_evidence_intelligence(artifacts)
    assert di["registry"]["counts"]["recent_docs"] == 1
    assert di["registry"]["recent_docs_decoded"][0]["value"] == "keys.txt"
    assert di["registry"]["counts"]["run_mru"] == 1
    assert di["dbx"]["newsgroup_count"] == 1
    assert di["dbx"]["authored_count"] == 0
    assert di["dbx"]["top_topics"]["cain"] == 1
    assert di["mirc"]["shared_urls"][0]["timestamp"] is None
    assert "UNKNOWN_LOCAL" in di["mirc"]["shared_urls"][0]["timestamp_uncertainty"]
    assert len(di["mirc"]["transfer_mentions"]) == 1
    assert di["browser"]["classification_counts"]["PRIMARY_NAVIGATION"] == 1
    assert di["browser"]["classification_counts"]["AD_TRACKER"] == 1

    corr_domains = {d["domain"] for d in di["cross_artifact_correlations"]["domains"]}
    assert "www.example.org" in corr_domains
    assert "ad.doubleclick.net" not in corr_domains

    corr_files = {f["filename"] for f in di["cross_artifact_correlations"]["files"]}
    assert "keys.txt" in corr_files
