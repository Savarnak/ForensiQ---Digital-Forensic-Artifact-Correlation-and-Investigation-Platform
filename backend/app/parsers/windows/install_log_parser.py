"""
Windows Application Installation Log Parser (Phase 8D, Milestone 2C.3).

Supports:
- Wise Installer text logs (e.g., 123WASP, Forte Agent, Cain & Abel, CuteFTP):
  extracts explicit installation timestamp, Title, Source installer path,
  Made Dir entries, File Copy counts, and RegDB keys/values (secret-redacted).
- WinPcap/NSIS uninstall string template logs (explicitly flagged as template,
  NOT a timestamped installation log).

Forensic rule: Never interpret extracted file timestamps as install timestamps.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser

_WISE_START_RE = re.compile(r"\*{3}\s+Installation Started\s+([0-9/]+\s+[0-9:]+)\s+\*{3}", re.I)
_SENSITIVE_KEY_RE = re.compile(r"(pass|pwd|secret|token|auth|credential)", re.I)


class InstallLogParser(BaseWindowsParser):
    """Parser for Wise Installer INSTALL.LOG and WinPcap template logs."""

    parser_name = "InstallLogParser"
    parser_version = "1.0.0"
    artifact_type = "WINDOWS_INSTALL_LOG"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "INSTALL.LOG",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        src = source_path or file_name
        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Zero-byte installation log."],
            }

        text = raw_bytes.decode("cp1252", errors="replace")
        lines = text.splitlines()

        # Check WinPcap uninstall string template format
        if "[Strings]" in text and "AppID=WinPcapInst" in text:
            app_id = None
            title = None
            for ln in lines:
                if ln.startswith("AppID="):
                    app_id = ln.split("=", 1)[1].strip()
                elif ln.startswith("1="):
                    title = ln.split("=", 1)[1].strip()
            rec = cls.build_record(
                case_id=case_id,
                evidence_id=evidence_id,
                record_index=0,
                source_path=src,
                evidence_sha256=evidence_sha256,
                record_type="INSTALL_LOG_TEMPLATE",
                raw_value={"app_id": app_id, "label": title},
                source_reference=f"{file_name}:lines 1..{len(lines)}",
                parsed_fields={
                    "log_format": "UNINSTALL_STRING_TEMPLATE",
                    "app_id": app_id,
                    "title": title,
                    "install_timestamp_raw": None,
                    "note": "File contains localized uninstall strings only — no installation timestamp recorded.",
                },
                timestamp=None,
                timestamp_timezone="NONE",
                timestamp_precision="NONE",
                timestamp_source="NONE",
                is_timestamp_ambiguous=True,
                is_duplicate_source=is_duplicate_source,
                is_independent_corroboration_source=is_independent_corroboration_source,
            )
            return {
                "status": "PARTIAL",
                "artifact_type": cls.artifact_type,
                "records": [rec],
                "summary": {"log_format": "UNINSTALL_STRING_TEMPLATE", "app_id": app_id, "total_records": 1},
                "warnings": ["WinPcap INSTALL.LOG is a string template; no install timestamp present."],
            }

        # Wise Installer log
        install_ts_raw: Optional[str] = None
        title: Optional[str] = None
        source_installer: Optional[str] = None
        made_dirs: List[str] = []
        copied_files_count = 0
        service_or_driver_refs: List[str] = []
        reg_keys: List[str] = []
        redacted_lines = 0

        for ln in lines:
            s = ln.strip()
            if not s:
                continue
            ms = _WISE_START_RE.search(s)
            if ms and not install_ts_raw:
                install_ts_raw = ms.group(1)
            elif s.startswith("Title:"):
                title = s.split(":", 1)[1].strip()
            elif s.startswith("Source:"):
                source_installer = s.split(":", 1)[1].strip()
            elif s.startswith("Made Dir:"):
                made_dirs.append(s.split(":", 1)[1].strip())
            elif s.startswith("File Copy:"):
                copied_files_count += 1
                fpath = s.split(":", 1)[1].strip()
                if fpath.lower().endswith((".sys", ".drv")) or "drivers\\" in fpath.lower():
                    service_or_driver_refs.append(fpath)
            elif s.startswith("RegDB Key:"):
                rk = s.split(":", 1)[1].strip()
                if _SENSITIVE_KEY_RE.search(rk):
                    redacted_lines += 1
                else:
                    reg_keys.append(rk)
            elif _SENSITIVE_KEY_RE.search(s) and "=" in s:
                redacted_lines += 1

        rec = cls.build_record(
            case_id=case_id,
            evidence_id=evidence_id,
            record_index=0,
            source_path=src,
            evidence_sha256=evidence_sha256,
            record_type="WISE_INSTALL_LOG_SUMMARY",
            raw_value={
                "title": title,
                "source_installer": source_installer,
                "install_timestamp_raw": install_ts_raw,
                "copied_files_count": copied_files_count,
            },
            source_reference=f"{file_name}:lines 1..{len(lines)}",
            parsed_fields={
                "log_format": "WISE_INSTALLER_LOG",
                "application_title": title,
                "source_installer_path": source_installer,
                "install_timestamp_raw": install_ts_raw,
                "made_directories": made_dirs,
                "copied_files_count": copied_files_count,
                "service_or_driver_refs": service_or_driver_refs,
                "registry_keys_modified": sorted(set(reg_keys)),
                "redacted_sensitive_lines": redacted_lines,
                "interpretation_note": (
                    "Wise INSTALL.LOG records installation actions and local timestamps; "
                    "it does NOT prove subsequent execution."
                ),
            },
            timestamp=None,
            timestamp_raw=install_ts_raw,
            timestamp_timezone="UNKNOWN_LOCAL" if install_ts_raw else "NONE",
            timestamp_precision="MINUTE" if install_ts_raw else "NONE",
            timestamp_source="WISE_INSTALL_LOG_HEADER" if install_ts_raw else "NONE",
            is_timestamp_ambiguous=True,
            timestamp_uncertainty_note="Wise INSTALL.LOG records local time without explicit timezone offset.",
            is_duplicate_source=is_duplicate_source,
            is_independent_corroboration_source=is_independent_corroboration_source,
        )
        return {
            "status": "PARSED",
            "artifact_type": cls.artifact_type,
            "records": [rec],
            "summary": {
                "log_format": "WISE_INSTALLER_LOG",
                "application_title": title,
                "source_installer_path": source_installer,
                "install_timestamp_raw": install_ts_raw,
                "copied_files_count": copied_files_count,
                "directories_created": len(made_dirs),
                "total_records": 1,
            },
            "warnings": [],
        }
