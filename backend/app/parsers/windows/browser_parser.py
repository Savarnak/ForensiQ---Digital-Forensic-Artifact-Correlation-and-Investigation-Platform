"""
Legacy Internet Explorer index.dat Forensic Parser (Phase 4).

Pure standard-library parser for MSIE URLCache MMF Ver 5.2 ('index.dat') databases.
Evaluated against libmsiecf/pymsiecf: not installed in backend/venv (Python 3.14.11),
and PyPI is unavailable offline in the sandbox.

Extracts:
- URL, REDR, and LEAK records with byte offsets
- Parsed domains, cache filenames, cache directory indices
- Last-modified and last-accessed Windows FILETIMEs
- Explicit index classification: COOKIE_INDEX vs BROWSER_HISTORY vs CACHE_INDEX

Forensic rule:
- Cached resources do NOT necessarily prove intentional user interaction.
- Never visit extracted URLs or connect to referenced domains.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

IE_INDEX_DAT_MAGIC = b"Client UrlCache MMF Ver"
BLOCK_SIZE = 0x80  # 128 bytes per standard allocation block


def _classify_index_kind(source_path: str) -> str:
    pl = (source_path or "").replace("\\", "/").lower()
    if "/cookies/" in pl or pl.startswith("cookies/") or ":cookies/" in pl:
        return "COOKIE_INDEX"
    if "history.ie5" in pl or "/history/" in pl:
        return "BROWSER_HISTORY"
    if "content.ie5" in pl or "temporary internet files" in pl:
        return "CACHE_INDEX"
    return "UNKNOWN_INDEX_DAT"


def _read_c_string(buf: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= limit or offset >= len(buf):
        return ""
    nul = buf.find(b"\x00", offset, min(limit, len(buf)))
    end = nul if nul != -1 else min(limit, len(buf))
    return buf[offset:end].decode("cp1252", errors="replace").strip()


def _parse_ie_url_fields(url_str: str) -> Dict[str, Optional[str]]:
    """
    Parses legacy IE index.dat prefixed URL entries (Visited:, :YYYYMMDDYYYYMMDD:,
    :Host:, Cookie:, file://HOST/...) while preserving the original raw URL untouched.
    """
    out: Dict[str, Optional[str]] = {
        "domain": None,
        "scheme": None,
        "normalized_url": None,
        "ie_history_prefix": None,
        "ie_user": None,
        "local_file_path": None,
    }
    if not url_str:
        return out

    rest = url_str.strip()
    # Strip "Visited: User@" or ":2004082620040827: User@"
    if "@" in rest:
        head, tail = rest.split("@", 1)
        if (
            head.lower().startswith("visited:")
            or head.lower().startswith("cookie:")
            or (head.startswith(":") and len(head) >= 18 and head[1:17].isdigit())
        ):
            out["ie_history_prefix"] = head.strip()
            # Extract user label between prefix colon and '@'
            parts = head.split(":")
            user_part = parts[-1].strip() if parts else ""
            if user_part:
                out["ie_user"] = user_part
            rest = tail.strip()

    # Handle ":Host: 4.12.220.254" entries
    if rest.lower().startswith(":host:"):
        host_val = rest[6:].strip().lower()
        out["domain"] = host_val or None
        out["scheme"] = "host_marker"
        out["normalized_url"] = host_val or None
        return out

    # Handle "Cookie:user@domain/path"
    if url_str.lower().startswith("cookie:") and "@" in url_str:
        dom = rest.split("/", 1)[0].strip().lower()
        out["domain"] = dom or None
        out["scheme"] = "cookie"
        out["normalized_url"] = rest
        return out

    # Standard schemes + remote file://HOST/... vs local file:///C:/...
    low = rest.lower()
    if low.startswith(("http://", "https://", "ftp://")):
        try:
            sp = urlsplit(rest)
            out["scheme"] = sp.scheme.lower()
            out["domain"] = sp.hostname.lower() if sp.hostname else None
            out["normalized_url"] = rest
        except ValueError:
            pass
    elif low.startswith("file:///"):
        out["scheme"] = "file"
        out["normalized_url"] = rest
        raw_path = rest[8:]
        # Convert forward slashes & percent-encoding minimally for cross-artifact path matching
        from urllib.parse import unquote
        out["local_file_path"] = unquote(raw_path).replace("/", "\\")
    elif low.startswith("file://"):
        try:
            sp = urlsplit(rest)
            out["scheme"] = "file"
            out["domain"] = sp.hostname.lower() if sp.hostname else None
            out["normalized_url"] = rest
        except ValueError:
            pass
    elif low.startswith(("about:", "res:", "ms-its:", "javascript:", "vbscript:")):
        out["scheme"] = low.split(":", 1)[0]
        out["normalized_url"] = rest

    return out


def _extract_domain(url_str: str) -> Optional[str]:
    return _parse_ie_url_fields(url_str)["domain"]


class BrowserIndexDatParser(BaseWindowsParser):
    """Pure-stdlib parser for legacy IE 'Client UrlCache MMF Ver 5.2' index.dat files."""

    parser_name = "BrowserIndexDatParser"
    artifact_type = "IE_INDEX_DAT"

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
        max_records: int = 5000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []

        if len(raw_bytes) < 0x100:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [f"index.dat file truncated ({len(raw_bytes)} < 256 bytes)."],
            }

        if not raw_bytes.startswith(IE_INDEX_DAT_MAGIC):
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Missing 'Client UrlCache MMF Ver' signature."],
            }

        sig_str = raw_bytes[:28].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        declared_size, hash_table_off = struct.unpack_from("<II", raw_bytes, 28)
        index_kind = _classify_index_kind(source_path or file_name)

        # Read cache directory names (offset 0x48..0x48+32*12 approx)
        cache_dirs: List[str] = []
        dir_count = struct.unpack_from("<I", raw_bytes, 0x48)[0] if len(raw_bytes) >= 0x4C else 0
        if 0 < dir_count <= 32:
            for i in range(dir_count):
                doff = 0x50 + i * 12
                if doff + 12 <= len(raw_bytes):
                    dname = raw_bytes[doff + 4 : doff + 12].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    if dname and dname.isprintable():
                        cache_dirs.append(dname)

        # Collect candidate record offsets from HASH tables (linked list) AND fallback block scan
        record_offsets: List[int] = []
        seen_offsets: set[int] = set()
        visited_hash_tables: set[int] = set()
        ht_off = hash_table_off

        while ht_off and ht_off not in visited_hash_tables and ht_off + 16 <= len(raw_bytes):
            if raw_bytes[ht_off : ht_off + 4] != b"HASH":
                break
            visited_hash_tables.add(ht_off)
            ht_blocks, next_ht_off = struct.unpack_from("<II", raw_bytes, ht_off + 4)
            ht_end = min(len(raw_bytes), ht_off + ht_blocks * BLOCK_SIZE)
            pos = ht_off + 16
            while pos + 8 <= ht_end:
                _flag, rec_off = struct.unpack_from("<II", raw_bytes, pos)
                pos += 8
                # Valid record offsets are non-zero, aligned, and past header
                if rec_off >= 0x100 and rec_off + 4 <= len(raw_bytes) and rec_off not in seen_offsets:
                    rsig = raw_bytes[rec_off : rec_off + 4]
                    if rsig in (b"URL ", b"REDR", b"LEAK"):
                        seen_offsets.add(rec_off)
                        record_offsets.append(rec_off)
            ht_off = next_ht_off

        # Also scan 128-byte aligned blocks for unlinked/deleted URL/REDR/LEAK entries
        fallback_added = 0
        for boff in range(0x100, len(raw_bytes) - 16, BLOCK_SIZE):
            if boff in seen_offsets:
                continue
            rsig = raw_bytes[boff : boff + 4]
            if rsig in (b"URL ", b"REDR", b"LEAK"):
                seen_offsets.add(boff)
                record_offsets.append(boff)
                fallback_added += 1

        record_offsets.sort()
        if fallback_added:
            warnings.append(
                f"Found {fallback_added} additional block-aligned record(s) outside active HASH tables (may include unlinked/slack entries)."
            )

        records: List[Dict[str, Any]] = []
        domains_seen: set[str] = set()
        type_counts: Dict[str, int] = {}
        capped = False

        for rec_off in record_offsets:
            if len(records) >= max_records:
                capped = True
                break

            rsig = raw_bytes[rec_off : rec_off + 4].decode("ascii", errors="replace").strip()
            blocks_used = struct.unpack_from("<I", raw_bytes, rec_off + 4)[0]
            rec_len = blocks_used * BLOCK_SIZE
            if blocks_used == 0 or blocks_used > 256 or rec_off + rec_len > len(raw_bytes):
                warnings.append(f"Skipping malformed {rsig} record at offset 0x{rec_off:X} (blocks={blocks_used}).")
                continue
            rec_end = rec_off + rec_len

            if rsig in ("URL", "LEAK"):
                if rec_len < 0x68:
                    continue
                mod_ft, acc_ft = struct.unpack_from("<QQ", raw_bytes, rec_off + 8)
                url_off = struct.unpack_from("<I", raw_bytes, rec_off + 0x34)[0]
                dir_idx = raw_bytes[rec_off + 0x38]
                fname_off = struct.unpack_from("<I", raw_bytes, rec_off + 0x3C)[0]
                hit_count = struct.unpack_from("<I", raw_bytes, rec_off + 0x54)[0]

                url_str = _read_c_string(raw_bytes, rec_off + url_off, rec_end) if url_off and url_off < rec_len else ""
                cache_fname = _read_c_string(raw_bytes, rec_off + fname_off, rec_end) if fname_off and fname_off < rec_len else ""
                url_parts = _parse_ie_url_fields(url_str)
                domain = url_parts["domain"]
                if domain:
                    domains_seen.add(domain)

                mod_ts = filetime_to_timestamp_info(mod_ft, "IE_INDEX_DAT_LAST_MODIFIED")
                acc_ts = filetime_to_timestamp_info(acc_ft, "IE_INDEX_DAT_LAST_ACCESSED")
                cache_subdir = cache_dirs[dir_idx] if dir_idx < len(cache_dirs) else None
                rec_type = f"IE_{index_kind}_{rsig}"
                type_counts[rec_type] = type_counts.get(rec_type, 0) + 1

                primary_ts = acc_ts if acc_ts["timestamp_utc"] else mod_ts
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=len(records),
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type=rec_type,
                        raw_value={
                            "record_signature": rsig,
                            "offset": f"0x{rec_off:X}",
                            "blocks": blocks_used,
                            "url_raw": url_str,
                        },
                        source_reference=f"Offset 0x{rec_off:X} ({rsig})",
                        parsed_fields={
                            "index_kind": index_kind,
                            "record_type_tag": rsig,
                            "record_offset": f"0x{rec_off:X}",
                            "url": url_str or None,
                            "normalized_url": url_parts["normalized_url"],
                            "scheme": url_parts["scheme"],
                            "ie_history_prefix": url_parts["ie_history_prefix"],
                            "ie_user": url_parts["ie_user"],
                            "local_file_path": url_parts["local_file_path"],
                            "domain": domain,
                            "cache_filename": cache_fname or None,
                            "cache_directory": cache_subdir,
                            "hit_count": hit_count,
                            "last_modified_time": mod_ts,
                            "last_accessed_time": acc_ts,
                            "interaction_note": (
                                "A cached resource or cookie index entry does NOT prove intentional user navigation."
                                if index_kind in ("CACHE_INDEX", "COOKIE_INDEX")
                                else "Browser history record; timestamps reflect IE index.dat metadata."
                            ),
                        },
                        timestamp=primary_ts["timestamp_utc"],
                        timestamp_raw=primary_ts["timestamp_raw"],
                        timestamp_timezone=primary_ts["timestamp_timezone"],
                        timestamp_precision=primary_ts["timestamp_precision"],
                        timestamp_source=primary_ts["timestamp_source"],
                        is_timestamp_ambiguous=primary_ts["is_timestamp_ambiguous"],
                        timestamp_uncertainty_note=(
                            "IE index.dat FILETIMEs are stored in UTC (note: weekly MSHist local-date boundaries differ)."
                        ),
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
            elif rsig == "REDR":
                url_str = _read_c_string(raw_bytes, rec_off + 0x10, rec_end)
                domain = _extract_domain(url_str)
                if domain:
                    domains_seen.add(domain)
                rec_type = f"IE_{index_kind}_REDR"
                type_counts[rec_type] = type_counts.get(rec_type, 0) + 1
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=len(records),
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type=rec_type,
                        raw_value={"record_signature": "REDR", "offset": f"0x{rec_off:X}", "url_raw": url_str},
                        source_reference=f"Offset 0x{rec_off:X} (REDR)",
                        parsed_fields={
                            "index_kind": index_kind,
                            "record_type_tag": "REDR",
                            "record_offset": f"0x{rec_off:X}",
                            "url": url_str or None,
                            "domain": domain,
                            "cache_filename": None,
                        },
                        timestamp=None,
                        timestamp_raw=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=False,
                        timestamp_uncertainty_note="REDR redirect records do not contain embedded timestamps.",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )

        if capped:
            warnings.append(f"Record list capped at max_records={max_records}.")

        status = "PARTIAL" if capped else ("PARSED_WITH_WARNINGS" if warnings else "PARSED")
        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "signature": sig_str,
                "index_kind": index_kind,
                "declared_file_size": declared_size,
                "actual_file_size": len(raw_bytes),
                "hash_table_offset": f"0x{hash_table_off:X}",
                "cache_directories": cache_dirs,
            },
            "records": records,
            "summary": {
                "index_kind": index_kind,
                "unique_domains": len(domains_seen),
                "domains_sample": sorted(domains_seen)[:25],
                "record_type_counts": dict(sorted(type_counts.items())),
                "total_records": len(records),
                "capped": capped,
            },
            "warnings": warnings,
        }
