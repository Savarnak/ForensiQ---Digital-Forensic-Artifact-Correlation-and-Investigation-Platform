"""
Windows Artifact Parser Manager (Phase 3).

Coordinates signature-first detection, read-only local binary verification
(SHA-256 via EvidenceService), bounded memory reads / streaming PCAP dispatch,
and explicit reporting for unsupported, malformed, signature-mismatch, empty,
trivial-template, and quarantined-executable artifacts.

Does NOT modify or replace LinuxArtifactParserManager.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from app.parsers.windows.agent_db_parser import ForteAgentDbParser
from app.parsers.windows.app_config_intel_parser import AppConfigIntelParser
from app.parsers.windows.artifact_detector import HEADER_SAMPLE_BYTES, detect_artifact
from app.parsers.windows.browser_parser import BrowserIndexDatParser
from app.parsers.windows.config_parser import ConfigAndShortcutParser
from app.parsers.windows.cookie_parser import CookieParser
from app.parsers.windows.dbx_parser import OutlookExpressDbxParser
from app.parsers.windows.evt_parser import LegacyWindowsEvtParser
from app.parsers.windows.info2_parser import WindowsXpInfo2Parser
from app.parsers.windows.install_log_parser import InstallLogParser
from app.parsers.windows.lnk_parser import LnkParser
from app.parsers.windows.mirc_parser import MircLogParser
from app.parsers.windows.pcap_parser import PcapParser
from app.parsers.windows.prefetch_parser import WindowsXpPrefetchParser
from app.parsers.windows.registry_parser import RegistryParser
from app.services.evidence_service import EvidenceService


class WindowsArtifactParserManager:
    """Binary-safe, provenance-preserving dispatcher for Windows forensic artifacts."""

    PARSER_MAP = {
        "mirc": MircLogParser,
        "lnk": LnkParser,
        "pcap": PcapParser,
        "registry": RegistryParser,
        "browser": BrowserIndexDatParser,
        "dbx": OutlookExpressDbxParser,
        "cookie": CookieParser,
        "config": ConfigAndShortcutParser,
        "prefetch": WindowsXpPrefetchParser,
        "evt": LegacyWindowsEvtParser,
        "info2": WindowsXpInfo2Parser,
        "agent_db": ForteAgentDbParser,
        "install_log": InstallLogParser,
        "app_config_intel": AppConfigIntelParser,
    }

    @classmethod
    def get_capabilities(cls) -> Dict[str, Dict[str, Any]]:
        """Explicit registry of supported Windows parsers, versions, and modes."""
        return {
            "mirc": {"parser": "MircLogParser", "version": MircLogParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["MIRC_LOG"]},
            "lnk": {"parser": "LnkParser", "version": LnkParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_LNK"]},
            "pcap": {"parser": "PcapParser", "version": PcapParser.parser_version, "mode": "streaming", "artifact_types": ["PCAP_CAPTURE"]},
            "registry": {"parser": "RegistryParser", "version": RegistryParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_REGISTRY_HIVE", "WINDOWS_REGISTRY_TX_LOG"]},
            "browser": {"parser": "BrowserIndexDatParser", "version": BrowserIndexDatParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["IE_INDEX_DAT"]},
            "dbx": {"parser": "OutlookExpressDbxParser", "version": OutlookExpressDbxParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["OUTLOOK_EXPRESS_DBX"]},
            "cookie": {"parser": "CookieParser", "version": CookieParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["IE_COOKIE_TEXT"]},
            "config": {"parser": "ConfigAndShortcutParser", "version": ConfigAndShortcutParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["INI_CONFIG", "INTERNET_SHORTCUT_URL", "BOOKMARK_FILE"]},
            "prefetch": {"parser": "WindowsXpPrefetchParser", "version": WindowsXpPrefetchParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_PREFETCH"]},
            "evt": {"parser": "LegacyWindowsEvtParser", "version": LegacyWindowsEvtParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_EVT_LOG"]},
            "info2": {"parser": "WindowsXpInfo2Parser", "version": WindowsXpInfo2Parser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_INFO2"]},
            "agent_db": {"parser": "ForteAgentDbParser", "version": ForteAgentDbParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["FORTE_AGENT_DATABASE"]},
            "install_log": {"parser": "InstallLogParser", "version": InstallLogParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["WINDOWS_INSTALL_LOG"]},
            "app_config_intel": {"parser": "AppConfigIntelParser", "version": AppConfigIntelParser.parser_version, "mode": "bounded_bytes", "artifact_types": ["APP_CONFIG_SUPPORTING"]},
        }

    @classmethod
    def parse_local_file(
        cls,
        file_path: str,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: Optional[str] = None,
        source_path: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        allowed_roots: Optional[List[str]] = None,
        max_non_streaming_bytes: int = 16 * 1024 * 1024,
        max_pcap_packet_records: int = 5000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        """
        Verifies local file path + SHA-256 strictly read-only, detects artifact type by
        signature first, and dispatches to the appropriate Windows parser (streaming for PCAP).
        """
        display_name = file_name or os.path.basename(file_path)
        display_source = source_path or file_path

        resolved, meta = EvidenceService.open_binary_artifact_verified(
            {
                "id": evidence_id,
                "file_name": display_name,
                "file_path": file_path,
                "hash_sha256": expected_sha256,
            },
            allowed_roots=allowed_roots,
        )
        if not resolved:
            return {
                "status": meta.get("status", "MISSING_OR_INVALID"),
                "artifact_type": "UNKNOWN",
                "parser_key": None,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [f"Local binary verification failed: {meta.get('status')}."],
                "verification": meta,
            }

        verified_sha256 = meta.get("disk_sha256")
        file_size = meta.get("size_bytes", 0)

        with open(resolved, "rb") as f:
            header = f.read(HEADER_SAMPLE_BYTES)

        detection = detect_artifact(
            file_name=display_name,
            header_bytes=header,
            file_size=file_size,
            source_path=display_source,
        )
        parser_key = detection["parser_key"]

        # Do not attempt to parse unsupported, quarantined, trivial, or signature-mismatch files
        if detection["parse_status"] in (
            "QUARANTINED_EXECUTABLE",
            "TRIVIAL_TEMPLATE",
            "SIGNATURE_MISMATCH",
            "DEFERRED_MULTIMODAL",
            "PLANNED_PHASE4",
            "UNSUPPORTED",
        ) or parser_key is None:
            return {
                "status": detection["parse_status"],
                "artifact_type": detection["artifact_type"],
                "parser_key": parser_key,
                "detection": detection,
                "verification": meta,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": detection["warnings"],
            }

        # Handle empty or header-malformed supported types explicitly
        if detection["parse_status"] == "EMPTY":
            return {
                "status": "EMPTY",
                "artifact_type": detection["artifact_type"],
                "parser_key": parser_key,
                "detection": detection,
                "verification": meta,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": detection["warnings"],
            }

        if parser_key == "pcap":
            parsed = PcapParser.parse_file(
                resolved,
                case_id=case_id,
                evidence_id=evidence_id,
                source_path=display_source,
                evidence_sha256=verified_sha256,
                max_packet_records=max_pcap_packet_records,
                is_duplicate_source=is_duplicate_source,
                is_independent_corroboration_source=is_independent_corroboration_source,
            )
            parsed["parser_key"] = "pcap"
            parsed["detection"] = detection
            parsed["verification"] = meta
            return parsed

        # Bounded memory read for non-streaming parsers (mIRC / LNK)
        raw_bytes, read_meta = EvidenceService.read_binary_artifact(
            {
                "id": evidence_id,
                "file_name": display_name,
                "file_path": resolved,
                "hash_sha256": verified_sha256,
            },
            max_bytes=max_non_streaming_bytes,
            allowed_roots=allowed_roots,
        )
        if raw_bytes is None:
            return {
                "status": read_meta.get("status", "READ_ERROR"),
                "artifact_type": detection["artifact_type"],
                "parser_key": parser_key,
                "detection": detection,
                "verification": read_meta,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [f"Binary read failed: {read_meta.get('status')}."],
            }

        parser_cls = cls.PARSER_MAP[parser_key]
        extra_kwargs: Dict[str, Any] = {}
        if parser_key == "registry":
            extra_kwargs["is_tx_log"] = (detection["artifact_type"] == "WINDOWS_REGISTRY_TX_LOG")
        parsed = parser_cls.parse_bytes(
            raw_bytes,
            case_id=case_id,
            evidence_id=evidence_id,
            file_name=display_name,
            source_path=display_source,
            evidence_sha256=verified_sha256,
            is_duplicate_source=is_duplicate_source,
            is_independent_corroboration_source=is_independent_corroboration_source,
            **extra_kwargs,
        )
        parsed["parser_key"] = parser_key
        parsed["detection"] = detection
        parsed["verification"] = read_meta
        return parsed

    @classmethod
    def to_normalized_event_dict(cls, record: Dict[str, Any]) -> Dict[str, Any]:
        """
        Maps a Phase 3 Windows parser record to a NormalizedForensicEvent-compatible dict
        without integrating into LangGraph yet.
        """
        rtype = record.get("record_type", "WINDOWS_EVENT")
        fields = record.get("parsed_fields") or {}
        if rtype.startswith("MIRC_"):
            category = "COMMUNICATION_ACTIVITY"
            actor = fields.get("nickname") or fields.get("actor") or fields.get("old_nickname")
            target = fields.get("channel") or fields.get("channel_or_ident") or fields.get("new_nickname") or fields.get("target")
            desc = f"{rtype}: {actor or ''} -> {target or ''}".strip(" :")
        elif rtype == "WINDOWS_LNK_SHORTCUT":
            category = "SHORTCUT_METADATA"
            actor = None
            target = fields.get("target_path")
            desc = f"Windows shortcut '{fields.get('shortcut_name')}' references '{target or 'UNKNOWN'}' (metadata only; not execution proof)"
        elif rtype == "PCAP_PACKET":
            category = "NETWORK_ACTIVITY"
            actor = fields.get("src_ip")
            target = fields.get("dst_ip")
            desc = f"{fields.get('transport_protocol')} packet {actor}:{fields.get('src_port')} -> {target}:{fields.get('dst_port')}"
        elif rtype.startswith("REGISTRY_"):
            category = "REGISTRY_METADATA"
            actor = None
            target = fields.get("key_path") or fields.get("embedded_hive_name")
            desc = f"{rtype}: {target or 'UNKNOWN'} ({fields.get('value_name') or fields.get('category') or ''})".strip()
        elif rtype.startswith("IE_"):
            category = "COOKIE_METADATA" if "COOKIE" in rtype else "BROWSER_ARTIFACT"
            actor = None
            target = fields.get("url") or fields.get("domain")
            desc = f"{rtype}: {fields.get('cookie_name') or target or 'UNKNOWN'}"
        elif rtype.startswith("DBX_"):
            category = "EMAIL_OR_NEWSGROUP"
            actor = fields.get("sender")
            target = fields.get("recipients") or fields.get("newsgroups") or fields.get("folder_name")
            desc = f"{rtype}: {fields.get('subject') or fields.get('folder_name') or 'UNKNOWN'}"
        elif rtype == "PREFETCH_EXECUTION_RECORD":
            category = "EXECUTION_ACTIVITY"
            actor = None
            target = fields.get("executable_name")
            desc = f"Windows XP Prefetch execution record for '{target or 'UNKNOWN'}' (run_count={fields.get('run_count')})"
        elif rtype == "WINDOWS_EVT_RECORD":
            category = "SYSTEM_EVENT_LOG"
            actor = fields.get("user_sid")
            target = fields.get("event_source")
            desc = f"EVT {fields.get('event_type')} Event ID {fields.get('event_id')} from '{target or 'UNKNOWN'}'"
        elif rtype == "RECYCLE_BIN_INFO2_RECORD":
            category = "DELETION_METADATA"
            actor = fields.get("recycler_sid")
            target = fields.get("original_full_path")
            desc = f"Recycle Bin INFO2 entry for '{target or 'UNKNOWN'}' (deletion metadata only)"
        elif rtype in ("INI_CONFIG_ENTRY", "MIRC_CONFIG_ENTRY", "URL_SHORTCUT_ENTRY", "GTK_BOOKMARK"):
            category = "CONFIGURATION_REFERENCE"
            actor = None
            target = fields.get("domain") or fields.get("uri") or fields.get("key")
            desc = f"{rtype}: [{fields.get('section', '')}] {fields.get('key') or fields.get('uri') or ''}".strip()
        else:
            category = "SYSTEM_ACTIVITY"
            actor = None
            target = None
            desc = rtype

        return {
            "case_id": record.get("case_id"),
            "event_type": rtype,
            "category": category,
            "event_timestamp": record.get("timestamp"),
            "timestamp_raw": record.get("timestamp_raw"),
            "timestamp_timezone": record.get("timestamp_timezone", "UNKNOWN"),
            "timestamp_precision": record.get("timestamp_precision", "NONE"),
            "timestamp_source": record.get("timestamp_source", "NONE"),
            "is_timestamp_ambiguous": bool(record.get("is_timestamp_ambiguous", True)),
            "source_evidence_id": record.get("evidence_id"),
            "source_filename": os.path.basename(record.get("original_source_path") or ""),
            "source_line_reference": record.get("source_reference", ""),
            "provenance": record.get("provenance") or {},
            "actor": actor,
            "action": rtype,
            "target": target,
            "raw_event": str(record.get("raw_value")),
            "normalized_description": desc,
            "confidence": 1.0,
            "verification_status": record.get("verification_status", "DIRECTLY_OBSERVED"),
            "metadata": {
                **fields,
                "is_duplicate_source": record.get("is_duplicate_source", False),
                "is_independent_corroboration_source": record.get("is_independent_corroboration_source", True),
                "timestamp_uncertainty_note": record.get("timestamp_uncertainty_note"),
                "warnings": record.get("warnings", []),
            },
        }
