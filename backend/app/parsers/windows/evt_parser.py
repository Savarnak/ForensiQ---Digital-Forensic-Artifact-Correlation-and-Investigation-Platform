"""
Legacy Windows XP EVT Event Log Parser (Phase 8D, Milestone 2C.2).

Pure standard-library parser strictly for legacy binary Windows NT/2000/XP/2003
EVT logs ('LfLe' magic, header length 0x30). Does NOT parse modern Vista+ EVTX.

Forensic rules:
- Validates header length, magic bytes, record boundaries, and trailing length.
- Handles wrapped/circular log structures safely without infinite loops.
- Does NOT fabricate event descriptions when message resources are unavailable.
- Does NOT conclude that auditing was disabled solely because SecEvent.Evt is empty.
"""
from __future__ import annotations

from datetime import datetime, timezone
import struct
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser

EVT_MAGIC = b"LfLe"
EVT_HEADER_SIZE = 0x30  # 48 bytes
EVT_EOF_MAGIC = b"\x11\x11\x11\x11\x22\x22\x22\x22\x33\x33\x33\x33\x44\x44\x44\x44"

_EVENT_TYPE_MAP = {
    0x0001: "ERROR",
    0x0002: "WARNING",
    0x0004: "INFORMATION",
    0x0008: "AUDIT_SUCCESS",
    0x0010: "AUDIT_FAILURE",
}


def _epoch_to_utc(epoch: int) -> Optional[str]:
    if not epoch or epoch <= 0:
        return None
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, ValueError, OverflowError):
        return None


def _decode_sid(raw: bytes) -> Optional[str]:
    if len(raw) < 8:
        return None
    rev = raw[0]
    sub_count = raw[1]
    if 8 + sub_count * 4 > len(raw):
        return None
    auth = int.from_bytes(raw[2:8], "big")
    subs = [str(struct.unpack_from("<I", raw, 8 + i * 4)[0]) for i in range(sub_count)]
    return f"S-{rev}-{auth}" + ("-" + "-".join(subs) if subs else "")


def _classify_event_category(source_name: str, event_id: int, event_type_name: str) -> str:
    sl = (source_name or "").lower()
    if sl in ("eventlog",):
        if event_id in (6005, 6009):
            return "SYSTEM_STARTUP"
        if event_id in (6006, 6008):
            return "SYSTEM_SHUTDOWN"
    if sl in ("user32",) and event_id == 1074:
        return "SYSTEM_SHUTDOWN"
    if "service control manager" in sl:
        return "SERVICE_ACTIVITY"
    if "msiinstaller" in sl or "installer" in sl:
        return "INSTALLATION_ACTIVITY"
    if "driver" in sl or sl in ("tcpip", "dhcp", "netbt", "ndis", "disk", "atapi", "w32time", "browser"):
        return "DRIVER_OR_SYSTEM_SUBSYSTEM"
    if event_type_name == "ERROR":
        return "APPLICATION_OR_SYSTEM_ERROR"
    if event_type_name == "WARNING":
        return "WARNING_EVENT"
    return "GENERAL_EVENT"


def _read_utf16z(buf: bytes, start: int) -> tuple[str, int]:
    pos = start
    while pos + 1 < len(buf):
        if buf[pos] == 0 and buf[pos + 1] == 0:
            return buf[start:pos].decode("utf-16-le", errors="replace"), pos + 2
        pos += 2
    return buf[start:].decode("utf-16-le", errors="replace"), len(buf)


class LegacyWindowsEvtParser(BaseWindowsParser):
    """Parser for legacy binary Windows XP EVT ('LfLe') event logs."""

    parser_name = "LegacyWindowsEvtParser"
    parser_version = "1.0.0"
    artifact_type = "WINDOWS_EVT_LOG"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "unknown.evt",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
        max_records: int = 5000,
    ) -> Dict[str, Any]:
        src = source_path or file_name
        size = len(raw_bytes)
        warnings: List[str] = []

        if size == 0:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Zero-byte EVT file."],
            }

        if raw_bytes.startswith(b"ElfFile\x00"):
            return {
                "status": "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "detected_format": "EVTX_MODERN"},
                "warnings": ["Modern EVTX file detected; this parser supports legacy Windows XP EVT ('LfLe') only."],
            }

        if size < EVT_HEADER_SIZE or raw_bytes[4:8] != EVT_MAGIC:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "actual_size_bytes": size},
                "warnings": ["Invalid or truncated legacy EVT header (missing 'LfLe' signature at offset 0x04)."],
            }

        hdr_len = struct.unpack_from("<I", raw_bytes, 0)[0]
        maj_ver, min_ver = struct.unpack_from("<II", raw_bytes, 8)
        first_off, next_off, next_rec_num, oldest_rec_num, max_file_sz, flags, retention = (
            struct.unpack_from("<IIIIIII", raw_bytes, 16)
        )
        if hdr_len != EVT_HEADER_SIZE:
            warnings.append(f"Unexpected EVT header length {hdr_len} (expected {EVT_HEADER_SIZE}).")

        is_wrapped = bool(flags & 0x0001)
        is_empty_log = (oldest_rec_num == 0 and next_rec_num <= 1 and first_off == next_off)
        if is_empty_log:
            note = "EVT log contains 0 event records."
            if "sec" in file_name.lower():
                note += " Do NOT conclude auditing was disabled solely from an empty SecEvent.Evt."
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "header": {
                    "version": f"{maj_ver}.{min_ver}",
                    "header_length": hdr_len,
                    "first_record_offset": first_off,
                    "end_record_offset": next_off,
                    "oldest_record_number": oldest_rec_num,
                    "next_record_number": next_rec_num,
                    "flags": f"0x{flags:X}",
                    "is_wrapped": is_wrapped,
                },
                "records": [],
                "summary": {
                    "total_records": 0,
                    "malformed_records": 0,
                    "category_counts": {},
                    "type_counts": {},
                    "empty_log_note": note,
                },
                "warnings": [note],
            }

        records: List[Dict[str, Any]] = []
        malformed_count = 0
        cat_counts: Dict[str, int] = {}
        type_counts: Dict[str, int] = {}

        # Scan safely starting from first_off (handles both linear and wrapped circular files)
        pos = max(EVT_HEADER_SIZE, first_off) if first_off < size else EVT_HEADER_SIZE
        visited: set[int] = set()
        record_idx = 0

        while pos + 8 <= size and record_idx < max_records:
            if pos in visited:
                warnings.append(f"Circular offset loop detected at 0x{pos:X}; stopping traversal.")
                break
            visited.add(pos)

            rec_len = struct.unpack_from("<I", raw_bytes, pos)[0]
            rec_sig = raw_bytes[pos + 4 : pos + 8]

            if rec_sig == EVT_EOF_MAGIC[:4] and pos + 16 <= size and raw_bytes[pos + 4 : pos + 20] == EVT_EOF_MAGIC:
                break  # Reached standard EVT EOF record

            if rec_sig != EVT_MAGIC:
                # In wrapped circular buffers, try scanning forward to next valid 'LfLe' boundary or stop
                if is_wrapped:
                    nxt = raw_bytes.find(EVT_MAGIC, pos + 4)
                    if nxt != -1 and nxt >= 4 and nxt - 4 not in visited:
                        pos = nxt - 4
                        malformed_count += 1
                        continue
                break

            if rec_len < 56 or pos + rec_len > size:
                malformed_count += 1
                warnings.append(f"Truncated or invalid EVT record length {rec_len} at offset 0x{pos:X}.")
                break

            trail_len = struct.unpack_from("<I", raw_bytes, pos + rec_len - 4)[0]
            if trail_len != rec_len:
                malformed_count += 1
                warnings.append(f"EVT record length mismatch at 0x{pos:X} (head={rec_len}, tail={trail_len}).")
                pos += 4
                continue

            rec_buf = raw_bytes[pos : pos + rec_len]
            (
                _len_hdr, _sig, rec_num, time_gen, time_writ, event_id_raw,
                event_type, num_strings, event_cat, _reserved_flags, _closing_rec,
                str_offset, user_sid_len, user_sid_off, _data_len, _data_off,
            ) = struct.unpack_from("<I4sIIIIHHHHIIIIII", rec_buf, 0)

            event_id = event_id_raw & 0xFFFF
            event_type_name = _EVENT_TYPE_MAP.get(event_type, f"TYPE_0x{event_type:X}")
            time_gen_utc = _epoch_to_utc(time_gen)
            time_writ_utc = _epoch_to_utc(time_writ)

            source_name, next_p = _read_utf16z(rec_buf, 56)
            computer_name, _ = _read_utf16z(rec_buf, next_p)

            user_sid = None
            if user_sid_len > 0 and user_sid_off + user_sid_len <= len(rec_buf) - 4:
                user_sid = _decode_sid(rec_buf[user_sid_off : user_sid_off + user_sid_len])

            insertion_strings: List[str] = []
            if num_strings > 0 and 56 <= str_offset < len(rec_buf) - 4:
                sp = str_offset
                for _ in range(min(num_strings, 32)):
                    if sp >= len(rec_buf) - 4:
                        break
                    s_val, sp = _read_utf16z(rec_buf, sp)
                    insertion_strings.append(s_val)

            category = _classify_event_category(source_name, event_id, event_type_name)
            cat_counts[category] = cat_counts.get(category, 0) + 1
            type_counts[event_type_name] = type_counts.get(event_type_name, 0) + 1

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=record_idx,
                    source_path=src,
                    evidence_sha256=evidence_sha256,
                    record_type="WINDOWS_EVT_RECORD",
                    raw_value={
                        "record_number": rec_num,
                        "event_id": event_id,
                        "event_id_raw": event_id_raw,
                        "source_name": source_name,
                        "event_type_code": event_type,
                        "time_generated_epoch": time_gen,
                        "time_written_epoch": time_writ,
                    },
                    source_reference=f"{file_name}@0x{pos:X}",
                    parsed_fields={
                        "record_number": rec_num,
                        "event_id": event_id,
                        "event_source": source_name,
                        "event_category_code": event_cat,
                        "event_category": category,
                        "event_type": event_type_name,
                        "time_generated_utc": time_gen_utc,
                        "time_written_utc": time_writ_utc,
                        "computer_name": computer_name,
                        "user_sid": user_sid,
                        "insertion_strings": insertion_strings,
                        "message_resource_available": False,
                        "record_offset_hex": f"0x{pos:X}",
                    },
                    timestamp=time_gen_utc,
                    timestamp_raw=str(time_gen),
                    timestamp_timezone="UTC" if time_gen_utc else "UNKNOWN",
                    timestamp_precision="SECOND" if time_gen_utc else "NONE",
                    timestamp_source="EVT_TIME_GENERATED_EPOCH",
                    is_timestamp_ambiguous=(time_gen_utc is None),
                    timestamp_uncertainty_note=(
                        "Legacy EVT TimeGenerated is stored as Unix epoch seconds (UTC); "
                        "event message text templates are NOT embedded and are not fabricated."
                    ),
                    verification_status="DIRECTLY_OBSERVED",
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )
            record_idx += 1
            pos += rec_len

        status = "PARTIAL" if malformed_count > 0 else ("PARSED_WITH_WARNINGS" if warnings else "PARSED")
        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "version": f"{maj_ver}.{min_ver}",
                "header_length": hdr_len,
                "first_record_offset": first_off,
                "end_record_offset": next_off,
                "oldest_record_number": oldest_rec_num,
                "next_record_number": next_rec_num,
                "flags": f"0x{flags:X}",
                "is_wrapped": is_wrapped,
            },
            "records": records,
            "summary": {
                "total_records": len(records),
                "malformed_records": malformed_count,
                "category_counts": dict(sorted(cat_counts.items())),
                "type_counts": dict(sorted(type_counts.items())),
            },
            "warnings": warnings,
        }
