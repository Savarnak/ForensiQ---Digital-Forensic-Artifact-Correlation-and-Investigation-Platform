"""
Windows XP Recycle Bin INFO2 Parser (Phase 8D, Milestone 2C.2).

Pure standard-library parser for Windows NT/2000/XP INFO2 files (version 5,
supporting 800-byte Unicode and 280-byte ASCII records).

Forensic rules:
- Distinguishes Recycle Bin deletion metadata from permanent destruction.
- Does NOT infer deliberate evidence concealment merely from a deletion record.
- Explicitly validates header version, record size, and file boundaries.
"""
from __future__ import annotations

import os
import struct
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

INFO2_HEADER_SIZE = 20
INFO2_VERSION_XP = 5
INFO2_RECORD_SIZE_UNICODE = 800
INFO2_RECORD_SIZE_ASCII = 280


def _drive_letter(drive_num: int) -> str:
    if 0 <= drive_num <= 25:
        return f"{chr(ord('A') + drive_num)}:"
    return f"DRIVE_{drive_num}"


class WindowsXpInfo2Parser(BaseWindowsParser):
    """Parser for Windows XP Recycle Bin INFO2 metadata files."""

    parser_name = "WindowsXpInfo2Parser"
    parser_version = "1.0.0"
    artifact_type = "WINDOWS_INFO2"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "INFO2",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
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
                "warnings": ["Zero-byte INFO2 file."],
            }

        if size < INFO2_HEADER_SIZE:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "actual_size_bytes": size},
                "warnings": [f"Truncated INFO2 header ({size} < {INFO2_HEADER_SIZE} bytes)."],
            }

        version, unk1, unk2, rec_size, header_total = struct.unpack_from("<IIIII", raw_bytes, 0)
        if version != INFO2_VERSION_XP:
            return {
                "status": "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "format_version": version},
                "warnings": [f"Unsupported INFO2 version {version}; expected Windows XP version 5."],
            }

        if rec_size not in (INFO2_RECORD_SIZE_UNICODE, INFO2_RECORD_SIZE_ASCII):
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "record_size": rec_size},
                "warnings": [f"Unexpected INFO2 record size {rec_size} (expected 800 or 280 bytes)."],
            }

        # Extract parent SID folder name from source path if present (e.g., RECYCLER/S-1-5-21-.../INFO2)
        recycler_sid = None
        for part in src.replace("\\", "/").split("/"):
            if part.upper().startswith("S-1-"):
                recycler_sid = part
                break

        payload_len = size - INFO2_HEADER_SIZE
        complete_count = payload_len // rec_size
        remainder = payload_len % rec_size
        if remainder != 0:
            warnings.append(
                f"Trailing {remainder} byte(s) after {complete_count} complete INFO2 record(s); file may be truncated."
            )

        records: List[Dict[str, Any]] = []
        for idx in range(complete_count):
            off = INFO2_HEADER_SIZE + idx * rec_size
            rec_buf = raw_bytes[off : off + rec_size]

            ascii_path = rec_buf[0:260].split(b"\x00", 1)[0].decode("cp1252", errors="replace").strip()
            rec_index = struct.unpack_from("<I", rec_buf, 260)[0]
            drive_num = struct.unpack_from("<I", rec_buf, 264)[0]
            del_ft = struct.unpack_from("<Q", rec_buf, 268)[0]
            file_sz = struct.unpack_from("<I", rec_buf, 276)[0]

            if rec_size == INFO2_RECORD_SIZE_UNICODE:
                uni_path = rec_buf[280:800].decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
                orig_path = uni_path or ascii_path
            else:
                orig_path = ascii_path

            drive_label = _drive_letter(drive_num)
            orig_name = os.path.basename(orig_path.replace("\\", "/")) if orig_path else ""
            _, ext = os.path.splitext(orig_name)
            recycled_name = f"D{drive_label[0].lower()}{rec_index}{ext}" if drive_label.endswith(":") else None
            del_ts = filetime_to_timestamp_info(del_ft, "INFO2_DELETION_FILETIME")

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=idx,
                    source_path=src,
                    evidence_sha256=evidence_sha256,
                    record_type="RECYCLE_BIN_INFO2_RECORD",
                    raw_value={
                        "recycle_bin_index": rec_index,
                        "drive_number": drive_num,
                        "original_path_ascii": ascii_path,
                        "deletion_filetime_raw": del_ts.get("timestamp_raw"),
                        "recorded_file_size_bytes": file_sz,
                    },
                    source_reference=f"{file_name}@0x{off:X}",
                    parsed_fields={
                        "original_file_name": orig_name,
                        "original_full_path": orig_path,
                        "recycle_bin_index": rec_index,
                        "drive_identifier": drive_label,
                        "deletion_time_utc": del_ts.get("timestamp_utc"),
                        "recorded_file_size_bytes": file_sz,
                        "expected_recycled_filename": recycled_name,
                        "recycler_sid": recycler_sid,
                        "deletion_note": (
                            "Recycle Bin INFO2 entry records deletion metadata only — "
                            "it does NOT prove permanent destruction or deliberate concealment."
                        ),
                    },
                    timestamp=del_ts.get("timestamp_utc"),
                    timestamp_raw=del_ts.get("timestamp_raw"),
                    timestamp_timezone=del_ts.get("timestamp_timezone", "UNKNOWN"),
                    timestamp_precision=del_ts.get("timestamp_precision", "NONE"),
                    timestamp_source=del_ts.get("timestamp_source", "INFO2_DELETION_FILETIME"),
                    is_timestamp_ambiguous=bool(del_ts.get("is_timestamp_ambiguous", False)),
                    timestamp_uncertainty_note=(
                        "Windows XP INFO2 deletion timestamp is stored as UTC FILETIME."
                    ),
                    verification_status="DIRECTLY_OBSERVED",
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )

        status = "PARTIAL" if remainder != 0 else ("PARSED_WITH_WARNINGS" if warnings else "PARSED")
        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "format_version": version,
                "record_size_bytes": rec_size,
                "header_total_size_field": header_total,
                "actual_size_bytes": size,
                "recycler_sid": recycler_sid,
            },
            "records": records,
            "summary": {
                "format_version": version,
                "record_size_bytes": rec_size,
                "complete_records": complete_count,
                "trailing_remainder_bytes": remainder,
                "recycler_sid": recycler_sid,
                "total_records": len(records),
            },
            "warnings": warnings,
        }
