"""
Unit tests for Phase 8D, Milestone 2C.3:
- Forte Agent database parser (partial RFC headers, downloaded vs authored warning,
  GROUPS.DAT catalog distinction, backup deduplication, errorlog.txt, unsupported IDX)
- Install log parser (Wise Installer, WinPcap template, credential redaction)
- App config & vendor default server list classifier (wizdata.dat, servers.dat, smdata.dat, hostlist.dat)
- Manager capabilities & SAM hard-guard check
"""
from __future__ import annotations

from app.parsers.windows.agent_db_parser import ForteAgentDbParser
from app.parsers.windows.app_config_intel_parser import AppConfigIntelParser
from app.parsers.windows.install_log_parser import InstallLogParser
from app.parsers.windows.manager import WindowsArtifactParserManager


def test_agent_partial_dat_and_downloaded_classification():
    blob = (
        b"\x00\x00\x00\x00"
        b"From: sender@example.org\r\n"
        b"Newsgroups: alt.test, alt.security\r\n"
        b"Subject: Test Post\r\n"
        b"Date: Fri, 27 Aug 2004 10:00:00 -0500\r\n"
        b"Message-ID: <abc123@example.org>\r\n"
        b"\r\nbody"
    )
    res = ForteAgentDbParser.parse_bytes(blob, case_id="case-win", file_name="00000152.DAT")
    assert res["status"] == "PARTIAL"
    assert res["summary"]["headers_extracted"] == 1
    pf = res["records"][0]["parsed_fields"]
    assert pf["message_id"] == "<abc123@example.org>"
    assert pf["is_cross_posted"] is True
    assert pf["message_origin_class"] == "DOWNLOADED_NEWSGROUP_CONTENT"


def test_agent_groups_backup_and_errorlog():
    grp_bak = ForteAgentDbParser.parse_bytes(b"alt.test\ncomp.misc\n", file_name="GRPDAT.BAK")
    assert grp_bak["summary"]["is_backup"] is True
    assert grp_bak["records"][0]["is_duplicate_source"] is True
    assert grp_bak["records"][0]["is_independent_corroboration_source"] is False

    err = ForteAgentDbParser.parse_bytes(
        b"8/20/2004 2:45:44 PM Error reported by winsock driver: Host name not found (Error 11004): Looking up news.example.net.\r\n",
        file_name="errorlog.txt",
    )
    assert err["status"] == "PARSED"
    assert err["summary"]["referenced_hosts"] == ["news.example.net"]
    assert err["records"][0]["timestamp_timezone"] == "UNKNOWN_LOCAL"

    idx = ForteAgentDbParser.parse_bytes(b"\x00\x00\x00\x00\xff\xff\xff\xff", file_name="00000152.IDX")
    assert idx["status"] == "UNSUPPORTED"


def test_install_log_wise_and_winpcap_template():
    wise = (
        "***  Installation Started 08/20/2004 10:05  ***\r\n"
        "Title: Test Tool\r\n"
        "Source: D:\\Drivers\\test_setup.exe\r\n"
        "Made Dir: C:\\Program Files\\TestTool\r\n"
        "File Copy: C:\\Program Files\\TestTool\\test.exe\r\n"
        "RegDB Key: Software\\TestTool\\Password\r\n"
    ).encode("cp1252")
    res = InstallLogParser.parse_bytes(wise, file_name="INSTALL.LOG")
    assert res["status"] == "PARSED"
    pf = res["records"][0]["parsed_fields"]
    assert pf["install_timestamp_raw"] == "08/20/2004 10:05"
    assert pf["redacted_sensitive_lines"] == 1
    assert pf["registry_keys_modified"] == []

    wp = b"[Strings]\r\nAppID=WinPcapInst\r\n1=Uninstall WinPcap\r\n"
    res_wp = InstallLogParser.parse_bytes(wp, file_name="INSTALL.LOG")
    assert res_wp["status"] == "PARTIAL"
    assert res_wp["summary"]["log_format"] == "UNINSTALL_STRING_TEMPLATE"


def test_app_config_vendor_lists_and_smdata_redaction():
    sm = AppConfigIntelParser.parse_bytes(b"\x22\x00\xff\xffCFolderRec", file_name="smdata.dat")
    assert sm["status"] == "UNSUPPORTED"
    assert sm["summary"]["credentials_extracted"] is False

    wiz = AppConfigIntelParser.parse_bytes(b"Remote FTP Host: ftp.example.com\r\n", file_name="wizdata.dat")
    assert wiz["status"] == "PARSED"
    assert wiz["summary"]["is_user_connection_history"] is False
    assert wiz["records"][0]["is_independent_corroboration_source"] is False

    srv = AppConfigIntelParser.parse_bytes(b"com,Commercial,whois.verisign-grs.com\r\n", file_name="servers.dat", source_path="Program Files/Whois/servers.dat")
    assert srv["status"] == "PARSED"
    assert srv["summary"]["is_user_connection_history"] is False

    hl = AppConfigIntelParser.parse_bytes(b"\x00\x00\x00\x00", file_name="hostlist.dat")
    assert hl["summary"]["all_zero_bytes"] is True


def test_manager_registers_m2c3_parsers():
    caps = WindowsArtifactParserManager.get_capabilities()
    assert {"agent_db", "install_log", "app_config_intel", "evt", "info2", "prefetch"}.issubset(set(caps.keys()))
