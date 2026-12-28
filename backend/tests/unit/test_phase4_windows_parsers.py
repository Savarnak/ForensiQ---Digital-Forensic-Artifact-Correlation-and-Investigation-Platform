"""
Isolated Synthetic Unit Tests for Phase 4 Windows Forensic Parsers.

All tests use synthetic in-memory / tmp_path fixtures and NEVER access real SCHARDT
files, argus_local.db, production Neon PostgreSQL, or S3.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct

from app.evidence.normalized_event import NormalizedForensicEvent
from app.parsers.windows.browser_parser import BrowserIndexDatParser, IE_INDEX_DAT_MAGIC
from app.parsers.windows.config_parser import ConfigAndShortcutParser
from app.parsers.windows.cookie_parser import CookieParser
from app.parsers.windows.dbx_parser import OE_DBX_MAGIC, OE_FOLDERS_CLSID_PREFIX, OutlookExpressDbxParser
from app.parsers.windows.manager import WindowsArtifactParserManager
from app.parsers.windows.registry_parser import REGF_MAGIC, RegistryParser


def _build_synthetic_reg_hive(dirty: bool = False) -> bytes:
    """Builds a minimal valid regf + hbin hive containing root nk, a REG_SZ value, and a sensitive value."""
    hbin = bytearray(4096)
    hbin[0:4] = b"hbin"
    struct.pack_into("<II", hbin, 4, 0, 4096)  # offset=0, size=4096

    def _put_cell(offset: int, payload: bytes) -> int:
        total = (4 + len(payload) + 7) & ~7
        struct.pack_into("<i", hbin, offset, -total)
        hbin[offset + 4 : offset + 4 + len(payload)] = payload
        return offset, total

    # Value 1 data ("http://example.invalid") at 0x200
    v1_str = "http://example.invalid\x00".encode("utf-16-le")
    d1_off, _ = _put_cell(0x200, v1_str)

    # Value 1 vk ("url1", REG_SZ) at 0x100
    vn1 = b"url1"
    vk1_body = struct.pack("<2sHIIIHH", b"vk", len(vn1), len(v1_str), d1_off, 1, 1, 0) + vn1
    vk1_off, _ = _put_cell(0x100, vk1_body)

    # Value 2 vk ("Password", inline DWORD 1234 -> redacted) at 0x160
    vn2 = b"Password"
    vk2_body = struct.pack("<2sHIIIHH", b"vk", len(vn2), 0x80000004, 1234, 4, 1, 0) + vn2
    vk2_off, _ = _put_cell(0x160, vk2_body)

    # Value list pointing to vk1 and vk2 at 0x1C0
    vl_off, _ = _put_cell(0x1C0, struct.pack("<II", vk1_off, vk2_off))

    # Root nk ("TypedURLs", 2 values, 0 subkeys) at 0x20
    kn = b"TypedURLs"
    ft = 127375000000000000
    nk_body = bytearray(76 + len(kn))
    nk_body[0:2] = b"nk"
    struct.pack_into("<H", nk_body, 2, 0x002C)  # KEY_COMP_NAME | ROOT
    struct.pack_into("<Q", nk_body, 4, ft)
    struct.pack_into("<I", nk_body, 20, 0)  # subkey_cnt
    struct.pack_into("<I", nk_body, 28, 0xFFFFFFFF)
    struct.pack_into("<I", nk_body, 36, 2)  # value_cnt
    struct.pack_into("<I", nk_body, 40, vl_off)
    struct.pack_into("<H", nk_body, 72, len(kn))
    nk_body[76:] = kn
    root_off, _ = _put_cell(0x20, bytes(nk_body))

    hdr = bytearray(4096)
    seq2 = 4 if dirty else 5
    struct.pack_into("<4sIIQIIIIII", hdr, 0, REGF_MAGIC, 5, seq2, ft, 1, 3, 0, 1, root_off, 4096)
    return bytes(hdr + hbin)


def _build_synthetic_index_dat() -> bytes:
    """Builds a minimal MSIE URLCache MMF Ver 5.2 index.dat with HASH table, URL, and REDR."""
    buf = bytearray(2048)
    sig = b"Client UrlCache MMF Ver 5.2\x00"
    buf[: len(sig)] = sig
    struct.pack_into("<II", buf, 28, len(buf), 0x100)  # size, hash table at 0x100

    # HASH table at 0x100 (2 blocks = 256B), points to URL at 0x200 and REDR at 0x300
    buf[0x100:0x104] = b"HASH"
    struct.pack_into("<II", buf, 0x104, 2, 0)
    struct.pack_into("<II", buf, 0x110, 0, 0x200)
    struct.pack_into("<II", buf, 0x118, 0, 0x300)

    # URL record at 0x200 (2 blocks = 256B)
    buf[0x200:0x204] = b"URL "
    struct.pack_into("<I", buf, 0x204, 2)
    ft = 127375000000000000
    struct.pack_into("<QQ", buf, 0x208, ft, ft)
    struct.pack_into("<I", buf, 0x234, 0x68)  # url offset
    buf[0x238] = 0
    struct.pack_into("<I", buf, 0x23C, 0xA0)  # cache filename offset
    struct.pack_into("<I", buf, 0x254, 3)     # hit count
    url_b = b"Visited: test@http://example.invalid/page.htm\x00"
    buf[0x268 : 0x268 + len(url_b)] = url_b
    fn_b = b"page[1].htm\x00"
    buf[0x2A0 : 0x2A0 + len(fn_b)] = fn_b

    # REDR record at 0x300 (1 block = 128B)
    buf[0x300:0x304] = b"REDR"
    struct.pack_into("<I", buf, 0x304, 1)
    redir_b = b"http://redirect.invalid/\x00"
    buf[0x310 : 0x310 + len(redir_b)] = redir_b
    return bytes(buf)


def _build_synthetic_dbx() -> bytes:
    """Builds a minimal valid OE DBX v5 file with 1 B-tree node, 1 IndexedInfo, and 1 message."""
    buf = bytearray(2048)
    buf[0:4] = OE_DBX_MAGIC
    buf[4:20] = b"\xc5\xfd\x74\x6f\x66\xe3" + b"\x00" * 10
    struct.pack_into("<I", buf, 0xC4, 1)       # entry count = 1
    struct.pack_into("<I", buf, 0xE4, 0x100)   # B-tree root at 0x100

    # B-tree node at 0x100
    struct.pack_into("<IIIIBB", buf, 0x100, 0x100, 0, 0, 0, 1, 1)
    struct.pack_into("<III", buf, 0x118, 0x200, 0, 0)  # info_ptr = 0x200

    # Message data block at 0x300
    raw_email = (
        b"Message-ID: <msg1@example.invalid>\r\n"
        b"Subject: Test Notice\r\n"
        b"From: sender@example.invalid\r\n"
        b"Newsgroups: alt.test\r\n"
        b"Date: Fri, 20 Aug 2004 10:00:00 -0400\r\n"
        b"\r\n"
        b"Hello body password=secretvalue\r\n"
    )
    struct.pack_into("<IIII", buf, 0x300, 0x300, 512, len(raw_email), 0)
    buf[0x310 : 0x310 + len(raw_email)] = raw_email

    # IndexedInfo at 0x200: idx 0x84 (direct body_ptr=0x300), idx 0x05 (indirect subject)
    subj_b = b"Test Notice\x00"
    entries = struct.pack("<II", 0x04 | 0x80 | (0x300 << 8), 0x05 | (0 << 8))
    body_len = len(entries) + len(subj_b)
    struct.pack_into("<IIHBB", buf, 0x200, 0x200, body_len, body_len, 2, 0)
    buf[0x20C : 0x20C + len(entries)] = entries
    buf[0x20C + len(entries) : 0x20C + body_len] = subj_b
    return bytes(buf)


def test_registry_parser_hive_redaction_txlog_and_malformed():
    hive = _build_synthetic_reg_hive(dirty=False)
    res = RegistryParser.parse_bytes(
        hive, case_id="c4", evidence_id="ev-r", file_name="NTUSER.DAT", source_path="NTUSER.DAT"
    )
    assert res["status"] == "PARSED"
    assert res["summary"]["keys_parsed"] == 1
    assert res["summary"]["values_parsed"] == 2
    assert res["summary"]["redacted_values"] == 1
    vals = {r["parsed_fields"]["value_name"]: r["parsed_fields"]["value_data"] for r in res["records"] if r["record_type"] == "REGISTRY_VALUE"}
    assert vals["url1"] == "http://example.invalid"
    assert vals["Password"] == "<REDACTED_SENSITIVE_VALUE>"
    # Ensure individual values never fabricate their own modification timestamps
    val_rec = next(r for r in res["records"] if r["record_type"] == "REGISTRY_VALUE")
    assert val_rec["timestamp"] is None

    # Dirty hive -> PARTIAL with explicit warning
    dirty_res = RegistryParser.parse_bytes(_build_synthetic_reg_hive(dirty=True), file_name="NTUSER.DAT")
    assert dirty_res["status"] == "PARTIAL"
    assert any("dirty" in w.lower() for w in dirty_res["warnings"])

    # Transaction log -> PARTIAL, recovery_performed == False
    tx_res = RegistryParser.parse_bytes(hive, file_name="ntuser.dat.LOG", is_tx_log=True)
    assert tx_res["status"] == "PARTIAL"
    assert tx_res["summary"]["recovery_performed"] is False

    # Malformed / truncated
    assert RegistryParser.parse_bytes(b"BAD", file_name="bad.dat")["status"] == "MALFORMED"


def test_browser_index_dat_parser_classification_and_malformed():
    raw = _build_synthetic_index_dat()
    hist = BrowserIndexDatParser.parse_bytes(
        raw, case_id="c4", evidence_id="ev-b", file_name="index.dat",
        source_path="Local Settings/History/History.IE5/index.dat",
    )
    assert hist["status"] == "PARSED"
    assert hist["header"]["index_kind"] == "BROWSER_HISTORY"
    assert hist["summary"]["total_records"] == 2
    assert "example.invalid" in hist["summary"]["domains_sample"]
    assert hist["records"][0]["timestamp"] is not None

    cache = BrowserIndexDatParser.parse_bytes(
        raw, file_name="index.dat", source_path="Temporary Internet Files/Content.IE5/index.dat"
    )
    assert cache["header"]["index_kind"] == "CACHE_INDEX"
    assert "does NOT prove intentional" in cache["records"][0]["parsed_fields"]["interaction_note"]

    cookies = BrowserIndexDatParser.parse_bytes(raw, file_name="index.dat", source_path="Cookies/index.dat")
    assert cookies["header"]["index_kind"] == "COOKIE_INDEX"

    assert BrowserIndexDatParser.parse_bytes(b"NO_SIG" * 60, file_name="index.dat")["status"] == "MALFORMED"
    assert BrowserIndexDatParser.parse_bytes(b"tiny", file_name="index.dat")["status"] == "MALFORMED"


def test_dbx_parser_messages_redaction_and_store_kinds():
    raw = _build_synthetic_dbx()
    res = OutlookExpressDbxParser.parse_bytes(
        raw, case_id="c4", evidence_id="ev-d",
        file_name="alt.test.dbx", source_path="Outlook Express/alt.test.dbx",
    )
    assert res["status"] == "PARSED"
    assert res["header"]["store_kind"] == "NEWSGROUP_STORE"
    assert len(res["records"]) == 1
    pf = res["records"][0]["parsed_fields"]
    assert pf["subject"] == "Test Notice"
    assert pf["message_id"] == "<msg1@example.invalid>"
    assert "<REDACTED>" in pf["body_preview"]
    assert "secretvalue" not in pf["body_preview"]
    assert "does NOT prove" in pf["authorship_note"]
    assert res["records"][0]["timestamp"] == "2004-08-20T14:00:00Z"

    # Folders.dbx detection
    f_raw = bytearray(512)
    f_raw[0:4] = OE_DBX_MAGIC
    f_raw[4:20] = OE_FOLDERS_CLSID_PREFIX + b"\x00" * 10
    f_res = OutlookExpressDbxParser.parse_bytes(bytes(f_raw), file_name="Folders.dbx")
    assert f_res["header"]["store_kind"] == "FOLDER_METADATA"

    assert OutlookExpressDbxParser.parse_bytes(b"bad", file_name="Inbox.dbx")["status"] == "MALFORMED"


def test_cookie_parser_redacts_values_and_decodes_filetimes():
    # Two valid records (2004 FILETIME) + 1 incomplete trailing record
    ft = 127375000000000000
    lo, hi = ft & 0xFFFFFFFF, (ft >> 32) & 0xFFFFFFFF
    raw = (
        f"sessionid\nsupersecretcookievalue\nexample.invalid/\n1\n{lo}\n{hi}\n{lo}\n{hi}\n*\n"
        f"short\nonlytwo\n*\n"
    ).encode("cp1252")
    res = CookieParser.parse_bytes(
        raw, case_id="c4", evidence_id="ev-c", file_name="user@example[1].txt", source_path="Cookies/user@example[1].txt"
    )
    assert res["status"] == "PARSED_WITH_WARNINGS"
    assert res["summary"]["cookies_parsed"] == 1
    assert res["records"][0]["parsed_fields"]["cookie_value"] == "<REDACTED>"
    assert "supersecretcookievalue" not in str(res["records"][0])
    assert res["records"][0]["parsed_fields"]["domain"] == "example.invalid"
    assert res["records"][0]["parsed_fields"]["is_secure"] is True


def test_config_parser_ini_url_gtk_and_secret_redaction():
    mirc_ini = (
        "[servers]\n"
        "n0=TestNet SERVER:irc.example.invalid:6667 GROUP:TestNet\n"
        "[ident]\n"
        "password=topsecret123\n"
        "path=C:\\Program Files\\mIRC\\logs\n"
    ).encode("cp1252")
    res = ConfigAndShortcutParser.parse_bytes(
        mirc_ini, case_id="c4", evidence_id="ev-cfg", file_name="mirc.ini", source_path="mIRC_Logs_Complete/mirc.ini"
    )
    assert res["status"] == "PARSED"
    assert res["summary"]["redacted_values"] == 1
    assert "topsecret123" not in str(res["records"])
    assert res["summary"]["mirc_server_entries_count"] == 1

    url_raw = (
        "[InternetShortcut]\r\n"
        "URL=http://example.invalid/start\r\n"
        "Modified=10030EF24086C4019E\r\n"
    ).encode("cp1252")
    ures = ConfigAndShortcutParser.parse_bytes(url_raw, file_name="Example.url", source_path="Favorites/Example.url")
    assert ures["status"] == "PARSED"
    mod_rec = next(r for r in ures["records"] if r["parsed_fields"]["key"] == "Modified")
    assert mod_rec["timestamp"] is not None
    assert mod_rec["timestamp"].startswith("2004-08-")

    empty_gtk = ConfigAndShortcutParser.parse_bytes(b"", file_name=".gtk-bookmarks", source_path=".gtk-bookmarks")
    assert empty_gtk["status"] == "EMPTY"


def test_manager_phase4_capabilities_and_normalized_event_compatibility(tmp_path: Path):
    caps = WindowsArtifactParserManager.get_capabilities()
    assert {"mirc", "lnk", "pcap", "registry", "browser", "dbx", "cookie", "config"}.issubset(set(caps.keys()))

    # Write synthetic index.dat & dispatch through manager with SHA-256 verification
    idat_bytes = _build_synthetic_index_dat()
    p = tmp_path / "index.dat"
    p.write_bytes(idat_bytes)
    sha = hashlib.sha256(idat_bytes).hexdigest()

    out = WindowsArtifactParserManager.parse_local_file(
        str(p), case_id="c4", evidence_id="ev-i", file_name="index.dat",
        source_path="Local Settings/History/History.IE5/index.dat",
        expected_sha256=sha, allowed_roots=[str(tmp_path)],
    )
    assert out["status"] == "PARSED"
    evt = NormalizedForensicEvent(**WindowsArtifactParserManager.to_normalized_event_dict(out["records"][0]))
    assert evt.category == "BROWSER_ARTIFACT"
    assert evt.event_timestamp is not None
