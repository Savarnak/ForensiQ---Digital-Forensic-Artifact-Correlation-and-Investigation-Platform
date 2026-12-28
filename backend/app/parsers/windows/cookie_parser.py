"""
Internet Explorer Cookie Text File Parser (Phase 4).

Pure standard-library parser for legacy IE cookie records delimited by '*'.
Redacts sensitive cookie values in outputs and never uses cookies for network requests.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info


def _split_domain_path(raw: str) -> tuple[Optional[str], Optional[str]]:
    if not raw:
        return None, None
    clean = raw.strip()
    if "/" in clean:
        dom, path = clean.split("/", 1)
        return (dom.lower() or None), ("/" + path)
    return (clean.lower() or None), "/"


class CookieParser(BaseWindowsParser):
    """Parses legacy Internet Explorer cookie files with strict value redaction."""

    parser_name = "CookieParser"
    artifact_type = "IE_COOKIE_TEXT"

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
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []
        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Empty cookie file (0 bytes)."],
            }

        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_bytes.decode("cp1252", errors="replace")
            warnings.append("Decoded using cp1252 fallback.")

        lines = text.splitlines()
        records: List[Dict[str, Any]] = []
        domains_seen: set[str] = set()
        block: List[str] = []
        block_start_line = 1

        def _flush_block(bl: List[str], start_ln: int) -> None:
            if not bl:
                return
            if len(bl) < 8:
                warnings.append(f"Incomplete cookie record at Line {start_ln} ({len(bl)} < 8 lines).")
                return
            name = bl[0].strip()
            value_len = len(bl[1])
            domain, path = _split_domain_path(bl[2])
            if domain:
                domains_seen.add(domain)

            try:
                flags = int(bl[3].strip())
                exp_low = int(bl[4].strip())
                exp_high = int(bl[5].strip())
                crt_low = int(bl[6].strip())
                crt_high = int(bl[7].strip())
            except ValueError:
                warnings.append(f"Non-integer timestamp/flag fields in cookie record at Line {start_ln}.")
                return

            expire_ft = ((exp_high & 0xFFFFFFFF) << 32) | (exp_low & 0xFFFFFFFF)
            create_ft = ((crt_high & 0xFFFFFFFF) << 32) | (crt_low & 0xFFFFFFFF)
            exp_ts = filetime_to_timestamp_info(expire_ft, "IE_COOKIE_EXPIRATION_FILETIME")
            crt_ts = filetime_to_timestamp_info(create_ft, "IE_COOKIE_CREATION_FILETIME")

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=len(records),
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type="IE_COOKIE_RECORD",
                    raw_value={
                        "cookie_name": name,
                        "value_redacted": True,
                        "value_length": value_len,
                        "domain_path": bl[2].strip(),
                        "flags": flags,
                    },
                    source_reference=f"Lines {start_ln}..{start_ln + len(bl) - 1}",
                    parsed_fields={
                        "cookie_name": name,
                        "cookie_value": "<REDACTED>",
                        "cookie_value_length": value_len,
                        "domain": domain,
                        "path": path,
                        "flags": flags,
                        "is_secure": bool(flags & 0x1),
                        "creation_time": crt_ts,
                        "expiration_time": exp_ts,
                        "usage_note": "Recovered cookies MUST NOT be used for authentication or network requests.",
                    },
                    timestamp=crt_ts["timestamp_utc"],
                    timestamp_raw=crt_ts["timestamp_raw"],
                    timestamp_timezone=crt_ts["timestamp_timezone"],
                    timestamp_precision=crt_ts["timestamp_precision"],
                    timestamp_source=crt_ts["timestamp_source"],
                    is_timestamp_ambiguous=crt_ts["is_timestamp_ambiguous"],
                    timestamp_uncertainty_note="IE cookie creation/expiration FILETIMEs are stored in UTC.",
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )

        for ln, line in enumerate(lines, start=1):
            if line.strip() == "*":
                _flush_block(block, block_start_line)
                block = []
                block_start_line = ln + 1
            else:
                if not block:
                    block_start_line = ln
                block.append(line)
        _flush_block(block, block_start_line)

        return {
            "status": "PARSED_WITH_WARNINGS" if warnings else ("PARSED" if records else "EMPTY"),
            "artifact_type": cls.artifact_type,
            "records": records,
            "summary": {
                "cookies_parsed": len(records),
                "unique_domains": len(domains_seen),
                "domains": sorted(domains_seen),
                "values_redacted": True,
                "total_records": len(records),
            },
            "warnings": warnings,
        }
