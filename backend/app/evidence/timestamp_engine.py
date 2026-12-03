"""
Forensic Timestamp Normalization Engine.
ForensiQ Phase 8.4.2.

Provides deterministic timestamp parsing to UTC, precision calculation,
and separate tracking for inferred years and timezone assumptions without silent date fabrication.
"""
from typing import Dict, Any, Optional
from datetime import datetime, timezone
import re


class ForensicTimestampEngine:
    """
    Normalizes forensic timestamps into UTC with documented precision and assumptions.
    """

    # Syslog / Auth.log standard timestamp: "Sep 11 09:12:01" or "Oct  1 04:05:06"
    SYSLOG_TS_PATTERN = re.compile(
        r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$"
    )

    # ISO 8601: "2026-09-11T09:12:01Z" or "2026-09-11 09:12:01+05:30"
    ISO_TS_PATTERN = re.compile(
        r"^(\d{4})-(\d{2})-(\d{2})[T\s](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([+-]\d{2}:?\d{2})|Z)?$"
    )

    # Mactime / sleuthkit format: "Fri Sep 11 2026 16:24:28"
    MACTIME_TS_PATTERN = re.compile(
        r"^[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})$"
    )

    MONTH_MAP = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
    }

    @classmethod
    def normalize_timestamp(
        cls,
        raw_ts: Optional[str],
        default_year: Optional[int] = 2026,
        year_basis: Optional[str] = "Case metadata (CASE-2026-UBUNTU-BENCHMARK-003)"
    ) -> Dict[str, Any]:
        """
        Normalizes any supported timestamp string into UTC ISO-8601 format.
        Returns detailed normalization metadata without fabricating missing timestamps.
        """
        if not raw_ts or not raw_ts.strip() or raw_ts.strip() in ("NO_TIMESTAMP_RECORDED", "UNKNOWN", "NONE"):
            return {
                "normalized_timestamp": None,
                "timestamp_raw": raw_ts,
                "precision": "NONE",
                "timezone": "NONE",
                "timezone_basis": "No timestamp recorded in source artifact",
                "is_ambiguous": False,
                "inferred_year": None,
                "inferred_year_basis": None
            }

        clean = raw_ts.strip()

        # 1. Check Mactime: "Fri Sep 11 2026 16:24:28"
        mac_match = cls.MACTIME_TS_PATTERN.match(clean)
        if mac_match:
            mon_str, day_str, yr_str, h_str, m_str, s_str = mac_match.groups()
            month = cls.MONTH_MAP.get(mon_str)
            if month:
                try:
                    dt = datetime(int(yr_str), month, int(day_str), int(h_str), int(m_str), int(s_str), tzinfo=timezone.utc)
                    return {
                        "normalized_timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "timestamp_raw": clean,
                        "precision": "SECOND",
                        "timezone": "UTC",
                        "timezone_basis": "SleuthKit mactime explicit UTC output",
                        "is_ambiguous": False,
                        "inferred_year": None,
                        "inferred_year_basis": None
                    }
                except ValueError:
                    pass

        # 2. Check ISO 8601
        iso_match = cls.ISO_TS_PATTERN.match(clean)
        if iso_match:
            _, _, _, _, _, _, ms_str, tz_str = iso_match.groups()
            try:
                iso_input = clean.replace(" ", "T", 1)
                if iso_input.endswith("Z"):
                    iso_input = iso_input[:-1] + "+00:00"
                dt = datetime.fromisoformat(iso_input)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                    tz_basis = "ISO timestamp lacked offset; assumed UTC"
                    ambig = True
                else:
                    dt = dt.astimezone(timezone.utc)
                    tz_basis = f"Converted explicit ISO offset ({tz_str or 'Z'}) to UTC"
                    ambig = False
                return {
                    "normalized_timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "timestamp_raw": clean,
                    "precision": "MILLISECOND" if ms_str else "SECOND",
                    "timezone": "UTC",
                    "timezone_basis": tz_basis,
                    "is_ambiguous": ambig,
                    "inferred_year": None,
                    "inferred_year_basis": None
                }
            except ValueError:
                pass

        # 3. Check Unix Epoch: e.g. "1726045921"
        if clean.isdigit() and len(clean) in (10, 13):
            try:
                val = int(clean)
                if len(clean) == 13:
                    val = val / 1000.0
                dt = datetime.fromtimestamp(val, tz=timezone.utc)
                return {
                    "normalized_timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "timestamp_raw": clean,
                    "precision": "MILLISECOND" if len(clean) == 13 else "SECOND",
                    "timezone": "UTC",
                    "timezone_basis": "Unix epoch seconds converted to UTC",
                    "is_ambiguous": False,
                    "inferred_year": None,
                    "inferred_year_basis": None
                }
            except (ValueError, OSError, OverflowError):
                pass

        # 4. Check Syslog / Auth.log: "Sep 11 09:12:01"
        sys_match = cls.SYSLOG_TS_PATTERN.match(clean)
        if sys_match:
            mon_str, day_str, h_str, m_str, s_str = sys_match.groups()
            month = cls.MONTH_MAP.get(mon_str)
            target_year = default_year or 2026
            if month:
                try:
                    dt = datetime(target_year, month, int(day_str), int(h_str), int(m_str), int(s_str), tzinfo=timezone.utc)
                    return {
                        "normalized_timestamp": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "timestamp_raw": clean,
                        "precision": "SECOND",
                        "timezone": "UTC",
                        "timezone_basis": "Assumed UTC (RFC 3164 syslog/auth.log omits timezone and year)",
                        "is_ambiguous": True,
                        "inferred_year": target_year,
                        "inferred_year_basis": year_basis or "Investigation case year"
                    }
                except ValueError:
                    pass

        # Unrecognized or invalid calendar timestamp format
        return {
            "normalized_timestamp": None,
            "timestamp_raw": clean,
            "precision": "UNKNOWN",
            "timezone": "UNKNOWN",
            "timezone_basis": "Unrecognized or invalid timestamp format",
            "is_ambiguous": True,
            "inferred_year": None,
            "inferred_year_basis": None
        }
