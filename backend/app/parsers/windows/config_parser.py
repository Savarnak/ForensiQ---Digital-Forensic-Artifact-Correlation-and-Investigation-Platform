"""
Windows Configuration, INI, Internet Shortcut (.url) & Bookmark Parser (Phase 4).

Pure standard-library parser supporting:
- .ini files (including mirc.ini, servers.ini, urls.ini, aliases.ini, popups.ini, desktop.ini)
- .url Internet shortcuts ([InternetShortcut], URL=, Modified= hex FILETIME)
- .gtk-bookmarks (handles empty files gracefully)

Forensic rules:
- Redacts passwords, tokens, passkeys, and secret-like values.
- Configured servers and URLs are REFERENCES ONLY, not proof of actual communication.
- Never connects to referenced URLs or servers.
"""
from __future__ import annotations

import os
import re
import struct
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|pass|pwd|token|secret|authkey|apikey|nickserv|private_key)"
)
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\r\n\"'<>|*?;]+")


def _parse_url_modified_hex(raw_hex: str) -> Dict[str, Any]:
    """Parses IE .url 'Modified=' little-endian hex FILETIME (+ optional checksum byte)."""
    clean = (raw_hex or "").strip()
    if len(clean) < 16:
        return filetime_to_timestamp_info(0, "URL_SHORTCUT_MODIFIED_TIME")
    try:
        raw_bytes = bytes.fromhex(clean[:16])
        ft_val = struct.unpack("<Q", raw_bytes)[0]
        info = filetime_to_timestamp_info(ft_val, "URL_SHORTCUT_MODIFIED_TIME")
        info["timestamp_raw"] = clean
        return info
    except (ValueError, struct.error):
        return {
            "timestamp_utc": None,
            "timestamp_raw": clean,
            "timestamp_timezone": "UNKNOWN",
            "timestamp_precision": "UNKNOWN",
            "timestamp_source": "URL_SHORTCUT_MODIFIED_TIME",
            "is_timestamp_ambiguous": True,
            "uncertainty_note": "Failed to decode hex FILETIME from .url Modified= field.",
        }


def _is_sensitive_key(key: str) -> bool:
    return bool(_SECRET_KEY_RE.search(key or ""))


class ConfigAndShortcutParser(BaseWindowsParser):
    """Forgiving stdlib parser for INI, mIRC config, .url shortcuts, and .gtk-bookmarks."""

    parser_name = "ConfigAndShortcutParser"
    artifact_type = "WINDOWS_CONFIG"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "",
        source_path: str = "",
        evidence_sha256: Optional[str] = None,
        max_records: int = 3000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []
        fname_l = (file_name or os.path.basename(source_path)).lower()
        _, ext = os.path.splitext(fname_l)
        is_gtk = fname_l == ".gtk-bookmarks" or ext == ".gtk-bookmarks"
        art_type = (
            "INTERNET_SHORTCUT_URL"
            if ext == ".url"
            else ("BOOKMARK_FILE" if is_gtk else "INI_CONFIG")
        )

        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": art_type,
                "records": [],
                "summary": {"total_records": 0, "sections": 0},
                "warnings": [f"Empty {art_type} file (0 bytes)."],
            }

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_bytes.decode("cp1252", errors="replace")
            warnings.append("Decoded using cp1252 fallback.")

        if is_gtk:
            return cls._parse_gtk_bookmarks(
                text, case_id, evidence_id, source_path, evidence_sha256,
                is_duplicate_source, is_independent_corroboration_source, warnings,
            )

        return cls._parse_ini_like(
            text, art_type, fname_l, case_id, evidence_id, source_path,
            evidence_sha256, max_records, is_duplicate_source, is_independent_corroboration_source, warnings,
        )

    @classmethod
    def _parse_gtk_bookmarks(
        cls, text: str, case_id, evidence_id, source_path, evidence_sha256,
        is_dup, is_ind, warnings,
    ) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        for ln, raw_line in enumerate(text.splitlines(), start=1):
            clean = raw_line.strip()
            if not clean:
                continue
            parts = clean.split(" ", 1)
            uri = parts[0]
            label = parts[1].strip() if len(parts) > 1 else None
            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=len(records),
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type="GTK_BOOKMARK",
                    artifact_type_override="BOOKMARK_FILE",
                    raw_value=raw_line,
                    source_reference=f"Line {ln}",
                    parsed_fields={"uri": uri, "label": label, "reference_only": True},
                    timestamp=None,
                    timestamp_raw=None,
                    timestamp_timezone="NONE",
                    timestamp_precision="NONE",
                    timestamp_source="NONE",
                    is_timestamp_ambiguous=False,
                    is_duplicate_source=is_dup,
                    is_independent_corroboration_source=is_ind,
                )
            )
        return {
            "status": "PARSED" if records else "EMPTY",
            "artifact_type": "BOOKMARK_FILE",
            "records": records,
            "summary": {"total_records": len(records)},
            "warnings": warnings,
        }

    @classmethod
    def _parse_ini_like(
        cls, text: str, art_type: str, fname_l: str, case_id, evidence_id,
        source_path, evidence_sha256, max_records: int, is_dup: bool, is_ind: bool,
        warnings: List[str],
    ) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        sections: set[str] = set()
        urls_found: set[str] = set()
        paths_found: set[str] = set()
        servers_found: List[str] = []
        redacted_count = 0
        current_section = "DEFAULT"
        is_mirc_cfg = fname_l in ("mirc.ini", "servers.ini", "urls.ini", "aliases.ini", "popups.ini") or "mirc" in (source_path or "").lower()
        capped = False

        for ln, raw_line in enumerate(text.splitlines(), start=1):
            clean = raw_line.strip()
            if not clean or clean.startswith((";", "#")):
                continue
            if clean.startswith("[") and clean.endswith("]"):
                current_section = clean[1:-1].strip() or "DEFAULT"
                sections.add(current_section)
                continue

            if len(records) >= max_records:
                capped = True
                break

            if "=" in clean:
                key, val = clean.split("=", 1)
                key = key.strip()
                val = val.strip()
            else:
                key, val = f"line_{ln}", clean

            was_redacted = False
            display_val = val
            if _is_sensitive_key(key):
                display_val = "<REDACTED_SECRET>"
                redacted_count += 1
                was_redacted = True

            # Extract passive references (URLs, Windows paths, mIRC server entries)
            ref_urls = [] if was_redacted else _URL_RE.findall(val)
            ref_paths = [] if was_redacted else _WIN_PATH_RE.findall(val)
            urls_found.update(ref_urls)
            paths_found.update(ref_paths)

            if is_mirc_cfg and current_section.lower() == "servers" and "SERVER:" in val:
                srv_label = val.split("GROUP:", 1)[0].strip()
                servers_found.append(srv_label[:120])

            ts_meta = {
                "timestamp_utc": None,
                "timestamp_raw": None,
                "timestamp_timezone": "NONE",
                "timestamp_precision": "NONE",
                "timestamp_source": "NONE",
                "is_timestamp_ambiguous": False,
                "uncertainty_note": None,
            }
            if art_type == "INTERNET_SHORTCUT_URL" and key.lower() == "modified":
                ts_meta = _parse_url_modified_hex(val)

            rec_type = (
                "URL_SHORTCUT_ENTRY"
                if art_type == "INTERNET_SHORTCUT_URL"
                else ("MIRC_CONFIG_ENTRY" if is_mirc_cfg else "INI_CONFIG_ENTRY")
            )
            domain = None
            if art_type == "INTERNET_SHORTCUT_URL" and key.lower() == "url":
                try:
                    domain = urlsplit(val).hostname
                except ValueError:
                    domain = None

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=len(records),
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type=rec_type,
                    artifact_type_override=art_type,
                    raw_value=f"{key}=<REDACTED_SECRET>" if was_redacted else raw_line,
                    source_reference=f"[{current_section}] Line {ln}",
                    parsed_fields={
                        "section": current_section,
                        "key": key,
                        "value": display_val,
                        "was_redacted": was_redacted,
                        "referenced_urls": ref_urls,
                        "referenced_paths": ref_paths,
                        "domain": domain,
                        "reference_only_note": "Configured servers, paths, and URLs are references only — NOT proof of communication or execution.",
                    },
                    timestamp=ts_meta["timestamp_utc"],
                    timestamp_raw=ts_meta["timestamp_raw"],
                    timestamp_timezone=ts_meta["timestamp_timezone"],
                    timestamp_precision=ts_meta["timestamp_precision"],
                    timestamp_source=ts_meta["timestamp_source"],
                    is_timestamp_ambiguous=ts_meta["is_timestamp_ambiguous"],
                    timestamp_uncertainty_note=ts_meta.get("uncertainty_note"),
                    is_duplicate_source=is_dup,
                    is_independent_corroboration_source=is_ind,
                )
            )

        if capped:
            warnings.append(f"Config entries capped at max_records={max_records}.")

        status = "PARTIAL" if capped else ("PARSED_WITH_WARNINGS" if warnings else ("PARSED" if records else "EMPTY"))
        return {
            "status": status,
            "artifact_type": art_type,
            "records": records,
            "summary": {
                "sections_count": len(sections),
                "sections": sorted(sections)[:30],
                "entries_parsed": len(records),
                "redacted_values": redacted_count,
                "referenced_urls_count": len(urls_found),
                "referenced_paths_count": len(paths_found),
                "mirc_server_entries_count": len(servers_found),
                "is_mirc_config": is_mirc_cfg,
                "total_records": len(records),
                "capped": capped,
            },
            "warnings": warnings,
        }
