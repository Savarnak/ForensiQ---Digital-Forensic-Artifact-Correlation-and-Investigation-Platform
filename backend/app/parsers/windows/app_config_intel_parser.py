"""
Application-Specific Configuration & Vendor Data Classifier (Phase 8D, Milestone 2C.3).

Strictly distinguishes vendor-bundled default server lists/templates from actual
user connection history, and NEVER extracts or displays passwords, tokens, or
stored credentials (e.g., CuteFTP smdata.dat is kept metadata-only).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser

_SECRET_RE = re.compile(r"(pass|pwd|secret|token|auth|credential)", re.I)


class AppConfigIntelParser(BaseWindowsParser):
    """Safe metadata/config classifier for Whois, CuteFTP, Look@LAN supporting files."""

    parser_name = "AppConfigIntelParser"
    parser_version = "1.0.0"
    artifact_type = "APP_CONFIG_SUPPORTING"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "unknown.dat",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        src = source_path or file_name
        fname_l = file_name.lower()

        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Zero-byte application data file."],
            }

        # CuteFTP smdata.dat (MFC binary Site Manager store — possible stored credentials!)
        if fname_l == "smdata.dat":
            return {
                "status": "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {
                    "data_origin": "BINARY_SITE_MANAGER_STORE_REDACTED",
                    "file_size_bytes": len(raw_bytes),
                    "credentials_extracted": False,
                    "total_records": 0,
                },
                "warnings": [
                    "CuteFTP smdata.dat is a proprietary binary Site Manager store; "
                    "retained metadata-only to avoid extracting or exposing stored credentials."
                ],
            }

        # CuteFTP wizdata.dat (vendor-bundled ISP FTP template list — NOT user connection history!)
        if fname_l == "wizdata.dat":
            text = raw_bytes.decode("cp1252", errors="replace")
            hosts = sorted(
                {ln.split(":", 1)[1].strip().lower() for ln in text.splitlines() if ln.lower().startswith("remote ftp host:")}
            )
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "records": [
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=0,
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="VENDOR_DEFAULT_SERVER_LIST",
                        raw_value={"template_host_count": len(hosts)},
                        source_reference=f"{file_name}:full_file",
                        parsed_fields={
                            "data_origin": "VENDOR_BUNDLED_TEMPLATE",
                            "template_ftp_hosts_sample": hosts[:15],
                            "template_ftp_host_count": len(hosts),
                            "is_user_connection_history": False,
                            "note": "Vendor-bundled ISP FTP setup templates — NOT proof of user connections.",
                        },
                        timestamp=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=True,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=False,
                    )
                ],
                "summary": {
                    "data_origin": "VENDOR_BUNDLED_TEMPLATE",
                    "template_ftp_host_count": len(hosts),
                    "is_user_connection_history": False,
                    "total_records": 1,
                },
                "warnings": ["Vendor-bundled template file; not user connection history."],
            }

        # Whois servers.dat (vendor TLD WHOIS server CSV — NOT user query history!)
        if fname_l == "servers.dat" and "whois" in src.lower():
            text = raw_bytes.decode("cp1252", errors="replace")
            rows = [ln.strip() for ln in text.splitlines() if ln.strip() and "," in ln]
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "records": [
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=0,
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="VENDOR_DEFAULT_SERVER_LIST",
                        raw_value={"tld_server_entries": len(rows)},
                        source_reference=f"{file_name}:lines 1..{len(rows)}",
                        parsed_fields={
                            "data_origin": "VENDOR_BUNDLED_DEFAULT_LIST",
                            "entry_count": len(rows),
                            "is_user_connection_history": False,
                            "note": "Vendor-bundled TLD WHOIS server directory — NOT proof of user queries.",
                        },
                        timestamp=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=True,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=False,
                    )
                ],
                "summary": {
                    "data_origin": "VENDOR_BUNDLED_DEFAULT_LIST",
                    "entry_count": len(rows),
                    "is_user_connection_history": False,
                    "total_records": 1,
                },
                "warnings": ["Vendor-bundled default server list; not user query history."],
            }

        # Look@LAN irunin.ini (safe installer variables linking local account / owner / IP)
        if fname_l == "irunin.ini" and "look@lan" in src.lower():
            text = raw_bytes.decode("cp1252", errors="replace")
            allowed_vars = ("%LANUSER%", "%LANIP%", "%ISUSERNTADMIN%", "%REGOWNER%", "%SRCFILE%", "%PRODUCTNAME%", "%PRODUCTVER%", "%USERNAME%")
            extracted: Dict[str, str] = {}
            for ln in text.splitlines():
                if "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                ks = k.strip().upper()
                if ks in allowed_vars:
                    extracted[ks] = v.strip()
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "records": [
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=0,
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="LOOKATLAN_INSTALL_CONFIG_VARS",
                        raw_value=extracted,
                        source_reference=f"{file_name}:[Variables]",
                        parsed_fields={
                            "lan_user": extracted.get("%LANUSER%"),
                            "lan_ip": extracted.get("%LANIP%"),
                            "is_admin": extracted.get("%ISUSERNTADMIN%"),
                            "registered_owner": extracted.get("%REGOWNER%"),
                            "username": extracted.get("%USERNAME%"),
                            "source_installer": extracted.get("%SRCFILE%"),
                            "product_name": extracted.get("%PRODUCTNAME%"),
                            "product_version": extracted.get("%PRODUCTVER%"),
                            "mac_address": None,
                            "attribution_warning": (
                                "Matching registered owner, local account name, and installer IP "
                                "does NOT independently prove physical operator identity."
                            ),
                        },
                        timestamp=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=True,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                ],
                "summary": {
                    "data_origin": "INSTALLER_CONFIG_VARIABLES",
                    "fields_extracted": sorted(extracted.keys()),
                    "total_records": 1,
                },
                "warnings": ["No MAC address present in irunin.ini."],
            }

        # Look@LAN hostlist.dat (4 zero bytes = empty placeholder)
        if fname_l == "hostlist.dat":
            is_zero = all(b == 0 for b in raw_bytes)
            return {
                "status": "PARSED" if is_zero else "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {
                    "data_origin": "EMPTY_PLACEHOLDER_BINARY" if is_zero else "BINARY_UNSUPPORTED",
                    "file_size_bytes": len(raw_bytes),
                    "all_zero_bytes": is_zero,
                    "total_records": 0,
                },
                "warnings": ["hostlist.dat contains only zero bytes (no saved hosts)." if is_zero else "Unsupported binary hostlist.dat format."],
            }

        return {
            "status": "UNSUPPORTED",
            "artifact_type": cls.artifact_type,
            "records": [],
            "summary": {"file_size_bytes": len(raw_bytes), "total_records": 0},
            "warnings": [f"No validated parser for '{file_name}'."],
        }
