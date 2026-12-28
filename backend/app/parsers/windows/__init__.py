"""
Structured Windows Forensic Parsers Package (Phase 3).

Provides binary-safe, signature-first artifact detection and parsing for
Windows forensic evidence with strict provenance, explicit timestamp uncertainty,
and non-destructive read-only analysis.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

PARSER_VERSION = "1.0.0"

# Windows FILETIME epoch: January 1, 1601 00:00:00 UTC (100-nanosecond intervals)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_MAX_REASONABLE_FILETIME = 2650467743999999999  # 9999-12-31T23:59:59Z


def filetime_to_timestamp_info(
    filetime_val: int,
    label: str = "EMBEDDED_TARGET_FILETIME",
) -> Dict[str, Any]:
    """
    Converts a 64-bit Windows FILETIME integer into structured timestamp metadata
    without fabricating dates for zero/unset or out-of-range values.
    """
    if not filetime_val or filetime_val == 0:
        return {
            "timestamp_utc": None,
            "timestamp_raw": "0",
            "timestamp_raw_hex": "0x0000000000000000",
            "timestamp_timezone": "NONE",
            "timestamp_precision": "NONE",
            "timestamp_source": label,
            "is_timestamp_ambiguous": False,
            "uncertainty_note": "FILETIME value is zero (unset / not recorded).",
        }
    if filetime_val < 0 or filetime_val > _MAX_REASONABLE_FILETIME:
        return {
            "timestamp_utc": None,
            "timestamp_raw": str(filetime_val),
            "timestamp_raw_hex": f"0x{filetime_val & 0xFFFFFFFFFFFFFFFF:016X}",
            "timestamp_timezone": "UNKNOWN",
            "timestamp_precision": "UNKNOWN",
            "timestamp_source": label,
            "is_timestamp_ambiguous": True,
            "uncertainty_note": "FILETIME value is out of representable UTC calendar range.",
        }
    try:
        microseconds = filetime_val // 10
        dt = _FILETIME_EPOCH + timedelta(microseconds=microseconds)
        return {
            "timestamp_utc": dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "timestamp_raw": str(filetime_val),
            "timestamp_raw_hex": f"0x{filetime_val:016X}",
            "timestamp_timezone": "UTC",
            "timestamp_precision": "MICROSECOND",
            "timestamp_source": label,
            "is_timestamp_ambiguous": False,
            "uncertainty_note": (
                "Windows FILETIME is stored in UTC (100-ns ticks since 1601-01-01); "
                "truncated to microsecond precision for ISO-8601 output."
            ),
        }
    except (OverflowError, ValueError) as exc:
        return {
            "timestamp_utc": None,
            "timestamp_raw": str(filetime_val),
            "timestamp_raw_hex": f"0x{filetime_val & 0xFFFFFFFFFFFFFFFF:016X}",
            "timestamp_timezone": "UNKNOWN",
            "timestamp_precision": "UNKNOWN",
            "timestamp_source": label,
            "is_timestamp_ambiguous": True,
            "uncertainty_note": f"FILETIME conversion failed: {exc}",
        }


class BaseWindowsParser:
    """Base class for Windows forensic parsers enforcing normalized, auditable provenance."""

    parser_name: str = "BaseWindowsParser"
    parser_version: str = PARSER_VERSION
    artifact_type: str = "WINDOWS_ARTIFACT"

    @classmethod
    def build_record(
        cls,
        *,
        case_id: Optional[str],
        evidence_id: Optional[str],
        record_index: int,
        source_path: str,
        evidence_sha256: Optional[str],
        record_type: str,
        raw_value: Any,
        source_reference: str,
        parsed_fields: Optional[Dict[str, Any]] = None,
        timestamp: Optional[str] = None,
        timestamp_raw: Optional[str] = None,
        timestamp_timezone: str = "UNKNOWN",
        timestamp_precision: str = "NONE",
        timestamp_source: str = "NONE",
        is_timestamp_ambiguous: bool = True,
        timestamp_uncertainty_note: Optional[str] = None,
        verification_status: str = "DIRECTLY_OBSERVED",
        warnings: Optional[List[str]] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
        artifact_type_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Creates a normalized Windows parser output record compatible with NormalizedForensicEvent."""
        art_type = artifact_type_override or cls.artifact_type
        return {
            "case_id": case_id,
            "evidence_id": evidence_id,
            "artifact_type": art_type,
            "record_type": record_type,
            "parser_name": cls.parser_name,
            "parser_version": cls.parser_version,
            "record_index": record_index,
            "original_source_path": source_path,
            "evidence_sha256": evidence_sha256,
            "raw_value": raw_value,
            "parsed_fields": parsed_fields or {},
            "timestamp": timestamp,
            "timestamp_raw": timestamp_raw,
            "timestamp_timezone": timestamp_timezone,
            "timestamp_precision": timestamp_precision,
            "timestamp_source": timestamp_source,
            "is_timestamp_ambiguous": is_timestamp_ambiguous,
            "timestamp_uncertainty_note": timestamp_uncertainty_note,
            "source_reference": source_reference,
            "verification_status": verification_status,
            "is_duplicate_source": is_duplicate_source,
            "is_independent_corroboration_source": is_independent_corroboration_source,
            "warnings": list(warnings) if warnings else [],
            "provenance": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "original_source_path": source_path,
                "evidence_sha256": evidence_sha256,
                "source_reference": source_reference,
                "parser_name": cls.parser_name,
                "parser_version": cls.parser_version,
                "extraction_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        }
