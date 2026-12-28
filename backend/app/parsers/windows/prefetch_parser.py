"""
Windows XP Prefetch Forensic Parser (Phase 8D, Milestone 2C.1).

Pure standard-library parser strictly for uncompressed Windows XP / 2003
Prefetch format (signature 'SCCA' at offset 0x04, version 17).

Forensic rules:
- Strictly rejects modern Windows 8+/10/11 compressed 'MAM' or other Prefetch
  versions without guessing layouts.
- Validates header signature, version, recorded file size, section offsets,
  record boundaries, and FILETIME timestamp validity.
- Referenced files/directories prove loader/prefetch association only — NOT
  individual user file access or modification.
- Run counts do NOT represent a complete historical execution timeline; only
  the single latest run FILETIME is stored in XP Prefetch v17.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

PREFETCH_SCCA_MAGIC = b"SCCA"
PREFETCH_MAM_MAGIC = b"MAM\x04"
PREFETCH_XP_VERSION = 17
XP_MIN_HEADER_SIZE = 0x98  # 152 bytes
XP_VOLUME_ENTRY_SIZE = 40


def _decode_utf16_null_list(blob: bytes) -> List[str]:
    text = blob.decode("utf-16-le", errors="ignore")
    out: List[str] = []
    for part in text.split("\x00"):
        cleaned = part.strip()
        if cleaned:
            out.append(cleaned)
    return out


class WindowsXpPrefetchParser(BaseWindowsParser):
    """Parser for uncompressed Windows XP Prefetch (SCCA v17) artifacts."""

    parser_name = "WindowsXpPrefetchParser"
    parser_version = "1.0.0"
    artifact_type = "WINDOWS_PREFETCH"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "unknown.pf",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        src = source_path or file_name
        actual_size = len(raw_bytes)
        warnings: List[str] = []

        if actual_size == 0:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Zero-byte Prefetch file."],
            }

        if raw_bytes.startswith(PREFETCH_MAM_MAGIC):
            return {
                "status": "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "detected_format": "MAM_COMPRESSED_MODERN"},
                "warnings": [
                    "Compressed Windows 8+/10/11 MAM Prefetch detected; "
                    "this parser supports uncompressed Windows XP SCCA v17 only."
                ],
            }

        if actual_size < XP_MIN_HEADER_SIZE:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "actual_size_bytes": actual_size},
                "warnings": [
                    f"Truncated Prefetch file ({actual_size} < {XP_MIN_HEADER_SIZE} minimum XP v17 header bytes)."
                ],
            }

        version = struct.unpack_from("<I", raw_bytes, 0x00)[0]
        signature = raw_bytes[0x04:0x08]
        if signature != PREFETCH_SCCA_MAGIC:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "signature_hex": signature.hex().upper()},
                "warnings": ["Missing 'SCCA' signature at offset 0x04."],
            }

        if version != PREFETCH_XP_VERSION:
            return {
                "status": "UNSUPPORTED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "format_version": version},
                "warnings": [
                    f"Unsupported Prefetch SCCA version {version}; "
                    "only Windows XP version 17 is supported (modern layouts are not applied)."
                ],
            }

        header_file_size = struct.unpack_from("<I", raw_bytes, 0x0C)[0]
        if header_file_size != actual_size:
            warnings.append(
                f"Header file size ({header_file_size}) differs from actual byte length ({actual_size})."
            )

        exe_name = raw_bytes[0x10:0x4C].decode("utf-16-le", errors="replace").split("\x00", 1)[0].strip()
        pf_hash_int = struct.unpack_from("<I", raw_bytes, 0x4C)[0]
        pf_hash_hex = f"{pf_hash_int:08X}"

        # Section descriptors (Windows XP v17)
        sec_a_off, sec_a_cnt = struct.unpack_from("<II", raw_bytes, 0x54)
        sec_b_off, sec_b_cnt = struct.unpack_from("<II", raw_bytes, 0x5C)
        sec_c_off, sec_c_len = struct.unpack_from("<II", raw_bytes, 0x64)
        sec_d_off, sec_d_cnt, sec_d_len = struct.unpack_from("<III", raw_bytes, 0x6C)

        last_run_ft = struct.unpack_from("<Q", raw_bytes, 0x78)[0]
        run_count = struct.unpack_from("<I", raw_bytes, 0x90)[0]

        last_run_ts = filetime_to_timestamp_info(last_run_ft, "PREFETCH_XP_V17_LAST_RUN_TIME")
        if last_run_ts.get("is_timestamp_ambiguous"):
            warnings.append(f"Last-run timestamp anomaly: {last_run_ts.get('uncertainty_note')}")

        # Validate Section C (filename strings)
        referenced_files: List[str] = []
        section_c_truncated = False
        if sec_c_len > 0:
            if sec_c_off + sec_c_len <= actual_size:
                referenced_files = _decode_utf16_null_list(raw_bytes[sec_c_off : sec_c_off + sec_c_len])
            else:
                section_c_truncated = True
                warnings.append(
                    f"Section C (filename strings) exceeds file bounds "
                    f"(offset={sec_c_off}, len={sec_c_len}, size={actual_size})."
                )

        # Validate Section D (volumes information, 40 bytes per entry in v17)
        volumes: List[Dict[str, Any]] = []
        referenced_directories: List[str] = []
        section_d_truncated = False
        if sec_d_cnt > 0 and sec_d_len > 0:
            if sec_d_off + sec_d_len > actual_size or sec_d_cnt * XP_VOLUME_ENTRY_SIZE > sec_d_len:
                section_d_truncated = True
                warnings.append(
                    f"Section D (volumes) exceeds bounds "
                    f"(offset={sec_d_off}, count={sec_d_cnt}, len={sec_d_len}, size={actual_size})."
                )
            else:
                sec_d_bytes = raw_bytes[sec_d_off : sec_d_off + sec_d_len]
                for i in range(sec_d_cnt):
                    base = i * XP_VOLUME_ENTRY_SIZE
                    dev_off, dev_chars, vol_ft, vol_serial, _fref_off, _fref_len, dir_off, dir_cnt, _unk = (
                        struct.unpack_from("<IIQIIIIII", sec_d_bytes, base)
                    )
                    dev_path = ""
                    dev_end = dev_off + dev_chars * 2
                    if dev_off < len(sec_d_bytes) and dev_end <= len(sec_d_bytes):
                        dev_path = sec_d_bytes[dev_off:dev_end].decode("utf-16-le", errors="ignore").rstrip("\x00")
                    vol_ts = filetime_to_timestamp_info(vol_ft, "PREFETCH_VOLUME_CREATION_TIME")

                    # Read directory strings table safely (uint16 char length + UTF-16LE + null)
                    vol_dirs: List[str] = []
                    if dir_cnt > 0 and dir_off < len(sec_d_bytes):
                        pos = dir_off
                        for _ in range(dir_cnt):
                            if pos + 2 > len(sec_d_bytes):
                                break
                            char_len = struct.unpack_from("<H", sec_d_bytes, pos)[0]
                            pos += 2
                            str_end = pos + (char_len + 1) * 2
                            if str_end > len(sec_d_bytes):
                                break
                            dstr = sec_d_bytes[pos : pos + char_len * 2].decode("utf-16-le", errors="ignore").rstrip("\x00")
                            if dstr:
                                vol_dirs.append(dstr)
                                referenced_directories.append(dstr)
                            pos = str_end

                    volumes.append({
                        "device_path": dev_path,
                        "volume_serial_hex": f"{vol_serial:08X}",
                        "volume_creation_time_utc": vol_ts.get("timestamp_utc"),
                        "directory_count": len(vol_dirs),
                    })

        # Bounds check Section A & B (metadata validation only)
        if sec_a_cnt > 0 and sec_a_off >= actual_size:
            warnings.append(f"Section A offset ({sec_a_off}) is out of bounds.")
        if sec_b_cnt > 0 and sec_b_off >= actual_size:
            warnings.append(f"Section B offset ({sec_b_off}) is out of bounds.")

        rec = cls.build_record(
            case_id=case_id,
            evidence_id=evidence_id,
            record_index=0,
            source_path=src,
            evidence_sha256=evidence_sha256,
            record_type="PREFETCH_EXECUTION_RECORD",
            raw_value={
                "prefetch_filename": file_name,
                "executable_name": exe_name,
                "prefetch_hash": pf_hash_hex,
                "format_version": version,
                "run_count": run_count,
                "last_run_filetime_raw": last_run_ts.get("timestamp_raw"),
            },
            source_reference=f"{file_name}@0x00",
            parsed_fields={
                "executable_name": exe_name,
                "prefetch_filename": file_name,
                "prefetch_hash": pf_hash_hex,
                "format_version": version,
                "run_count": run_count,
                "last_run_time_utc": last_run_ts.get("timestamp_utc"),
                "referenced_files": referenced_files,
                "referenced_file_count": len(referenced_files),
                "referenced_directories": referenced_directories,
                "referenced_directory_count": len(referenced_directories),
                "volumes": volumes,
                "section_a_count": sec_a_cnt,
                "section_b_count": sec_b_cnt,
                "execution_evidence_note": (
                    "Prefetch provides loader-level execution evidence. "
                    "Referenced files do NOT prove individual user file access. "
                    "Run count does NOT provide a complete historical execution timeline."
                ),
            },
            timestamp=last_run_ts.get("timestamp_utc"),
            timestamp_raw=last_run_ts.get("timestamp_raw"),
            timestamp_timezone=last_run_ts.get("timestamp_timezone", "UNKNOWN"),
            timestamp_precision=last_run_ts.get("timestamp_precision", "NONE"),
            timestamp_source=last_run_ts.get("timestamp_source", "PREFETCH_XP_V17_LAST_RUN_TIME"),
            is_timestamp_ambiguous=bool(last_run_ts.get("is_timestamp_ambiguous", False)),
            timestamp_uncertainty_note=(
                "Windows XP Prefetch v17 records only the latest run timestamp (UTC FILETIME) "
                "and a cumulative run count — earlier execution timestamps are not stored."
            ),
            verification_status="DIRECTLY_OBSERVED",
            warnings=warnings,
            is_duplicate_source=is_duplicate_source,
            is_independent_corroboration_source=is_independent_corroboration_source,
        )

        status = "PARTIAL" if (section_c_truncated or section_d_truncated) else (
            "PARSED_WITH_WARNINGS" if warnings else "PARSED"
        )
        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "format_version": version,
                "signature": "SCCA",
                "header_file_size": header_file_size,
                "actual_size_bytes": actual_size,
                "executable_name": exe_name,
                "prefetch_hash": pf_hash_hex,
            },
            "records": [rec],
            "summary": {
                "format_version": version,
                "executable_name": exe_name,
                "prefetch_hash": pf_hash_hex,
                "run_count": run_count,
                "last_run_time_utc": last_run_ts.get("timestamp_utc"),
                "referenced_file_count": len(referenced_files),
                "referenced_directory_count": len(referenced_directories),
                "volume_count": len(volumes),
                "total_records": 1,
            },
            "warnings": warnings,
        }
