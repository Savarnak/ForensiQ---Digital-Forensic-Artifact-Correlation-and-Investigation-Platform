"""
Windows Registry Hive Forensic Parser (Phase 4).

Pure standard-library parser for Windows NT/2000/XP/Vista+ 'regf' registry hives
(NTUSER.DAT, UsrClass.dat) — handles regf header, hbin blocks, nk key nodes,
lf/lh/li/ri subkey lists, and vk value nodes (including inline data and db/big-data
limits with explicit warnings).

Library evaluation:
- python-registry and libregf/pyregf are NOT installed in backend/venv (Python 3.14.11),
  and PyPI is unavailable offline in the sandbox. Pure stdlib guarantees Python 3.14.11
  compatibility with zero external dependencies and explicit PARTIAL status where
  advanced structures (e.g., dirty transaction-log replay, big-data 'db' cells) are
  not implemented.

Forensic rules:
- Distinguishes primary hives from transaction/recovery logs (.LOG/.LOG1/.LOG2).
- Does NOT claim transaction-log recovery (records header metadata only).
- Key last-write timestamps are NOT individual value modification timestamps.
"""
from __future__ import annotations

import codecs
import struct
from typing import Any, Dict, List, Optional, Tuple

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

REGF_MAGIC = b"regf"
HBIN_MAGIC = b"hbin"
HBIN_START_OFFSET = 0x1000  # 4096 bytes

# Registry value types
REG_TYPES = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST",
    11: "REG_QWORD",
}

# Forensic category patterns keyed on lowercased registry key paths
_CATEGORY_RULES = [
    ("USER_ASSIST", ("\\userassist\\",)),
    ("TYPED_URLS", ("\\typedurls",)),
    ("RUN_OR_RUN_MRU", ("\\currentversion\\run", "\\runmru", "\\runonce")),
    ("RECENT_DOCS", ("\\recentdocs",)),
    ("SHELL_ACTIVITY", ("\\bagmru", "\\bags\\", "\\comdlg32\\", "\\shell\\")),
    ("APPLICATION_SETTINGS", ("\\mirc", "\\outlook express", "\\identities\\", "\\software\\microsoft\\internet explorer")),
]

# Value names whose data should be redacted in summaries/reports
_SENSITIVE_VALUE_NAMES = ("password", "passwd", "pwd", "secret", "token", "auth", "smtp password", "pop3 password", "imap password")


def _classify_key_category(key_path: str) -> str:
    kp = key_path.lower()
    for cat, needles in _CATEGORY_RULES:
        if any(n in kp for n in needles):
            return cat
    return "USER_CONFIGURATION"


def _is_sensitive_value_name(name: str) -> bool:
    nl = (name or "").lower()
    return any(s in nl for s in _SENSITIVE_VALUE_NAMES)


def _decode_utf16_null_strings(raw: bytes) -> List[str]:
    """Extracts readable UTF-16LE null-terminated strings from Windows MRU/RecentDocs binary blobs."""
    if len(raw) < 4:
        return []
    text = raw.decode("utf-16-le", errors="ignore")
    out: List[str] = []
    for part in text.split("\x00"):
        cleaned = "".join(ch for ch in part if ch.isprintable()).strip()
        if len(cleaned) >= 2:
            out.append(cleaned)
    return out


def _decode_userassist_xp_blob(raw: bytes) -> Dict[str, Any]:
    """Decodes Windows XP 16-byte UserAssist binary value (run_count starts at 5 in XP)."""
    info: Dict[str, Any] = {"size_bytes": len(raw)}
    if len(raw) >= 16:
        _session_id, raw_count, ft = struct.unpack_from("<IIQ", raw, 0)
        info["raw_run_count"] = raw_count
        info["estimated_run_count"] = max(0, raw_count - 5) if raw_count >= 5 else 0
        if ft > 0:
            ts_info = filetime_to_timestamp_info(ft, "USERASSIST_LAST_EXEC_TIME")
            if ts_info.get("timestamp_utc"):
                info["last_exec_utc"] = ts_info["timestamp_utc"]
    return info


def _decode_value_data(val_type: int, raw: bytes, value_name: str, key_path: str) -> Tuple[Any, bool]:
    """Decodes common registry value types safely without fabricating values."""
    if _is_sensitive_value_name(value_name):
        return "<REDACTED_SENSITIVE_VALUE>", True

    if val_type in (1, 2):  # REG_SZ / REG_EXPAND_SZ
        decoded = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        return decoded, False
    if val_type == 7:  # REG_MULTI_SZ
        parts = [p for p in raw.decode("utf-16-le", errors="replace").split("\x00") if p]
        return parts, False
    if val_type == 4 and len(raw) >= 4:  # REG_DWORD
        return struct.unpack_from("<I", raw, 0)[0], False
    if val_type == 5 and len(raw) >= 4:  # REG_DWORD_BIG_ENDIAN
        return struct.unpack_from(">I", raw, 0)[0], False
    if val_type == 11 and len(raw) >= 8:  # REG_QWORD
        return struct.unpack_from("<Q", raw, 0)[0], False
    if val_type == 3:
        kp_l = key_path.lower()
        out: Dict[str, Any] = {"hex_preview": raw[:32].hex().upper(), "size_bytes": len(raw)}
        if "\\userassist\\" in kp_l and len(raw) >= 16:
            out.update(_decode_userassist_xp_blob(raw))
        elif "\\recentdocs" in kp_l and value_name != "MRUListEx":
            strs = _decode_utf16_null_strings(raw)
            if strs:
                out["decoded_recent_doc"] = strs[0]
        elif "\\lastvisitedmru" in kp_l and value_name != "MRUList":
            strs = _decode_utf16_null_strings(raw)
            if strs:
                out["decoded_mru_app"] = strs[0]
                if len(strs) >= 2:
                    out["decoded_mru_path"] = strs[1]
        return out, False
    return {"hex_preview": raw[:32].hex().upper(), "size_bytes": len(raw)}, False


class RegistryParser(BaseWindowsParser):
    """Pure-stdlib Windows Registry hive parser ('regf' v1.3+)."""

    parser_name = "RegistryParser"
    artifact_type = "WINDOWS_REGISTRY_HIVE"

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
        is_tx_log: bool = False,
        max_keys: int = 5000,
        max_values: int = 10000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []

        if len(raw_bytes) < 64:
            return {
                "status": "MALFORMED",
                "artifact_type": "WINDOWS_REGISTRY_TX_LOG" if is_tx_log else cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [f"Registry file truncated ({len(raw_bytes)} < 64 bytes)."],
            }

        sig, seq1, seq2, hdr_ft, maj_ver, min_ver, hive_type, hive_fmt, root_cell_off, bins_size = (
            struct.unpack_from("<4sIIQIIIIII", raw_bytes, 0)
        )
        if sig != REGF_MAGIC:
            return {
                "status": "MALFORMED",
                "artifact_type": "WINDOWS_REGISTRY_TX_LOG" if is_tx_log else cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [f"Invalid regf signature: {sig!r}."],
            }

        hdr_ts = filetime_to_timestamp_info(hdr_ft, "REGISTRY_HEADER_LAST_WRITE")
        hive_name_raw = raw_bytes[0x30:0x70]
        hive_name = hive_name_raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0] or file_name
        is_dirty = (seq1 != seq2)
        if is_dirty:
            warnings.append(
                f"Registry hive sequence mismatch ({seq1} != {seq2}): hive may be dirty; "
                "transaction log recovery is NOT performed."
            )

        # Explicitly distinguish transaction/recovery logs — DO NOT claim recovery!
        fname_l = (file_name or "").lower()
        if is_tx_log or fname_l.endswith((".log", ".log1", ".log2", ".dat.log")):
            rec = cls.build_record(
                case_id=case_id,
                evidence_id=evidence_id,
                record_index=0,
                source_path=source_path,
                evidence_sha256=evidence_sha256,
                record_type="REGISTRY_TX_LOG_HEADER",
                artifact_type_override="WINDOWS_REGISTRY_TX_LOG",
                raw_value={
                    "signature": "regf",
                    "sequence_primary": seq1,
                    "sequence_secondary": seq2,
                    "version": f"{maj_ver}.{min_ver}",
                    "hive_bins_size": bins_size,
                    "embedded_hive_name": hive_name,
                },
                source_reference="Offset 0..511 (regf header)",
                parsed_fields={
                    "registry_artifact_kind": "TRANSACTION_LOG",
                    "sequence_primary": seq1,
                    "sequence_secondary": seq2,
                    "is_dirty": is_dirty,
                    "format_version": f"{maj_ver}.{min_ver}",
                    "embedded_hive_name": hive_name,
                    "recovery_performed": False,
                    "limitation": "Transaction log header parsed only; dirty-hive recovery is NOT implemented.",
                },
                timestamp=hdr_ts["timestamp_utc"],
                timestamp_raw=hdr_ts["timestamp_raw"],
                timestamp_timezone=hdr_ts["timestamp_timezone"],
                timestamp_precision=hdr_ts["timestamp_precision"],
                timestamp_source=hdr_ts["timestamp_source"],
                is_timestamp_ambiguous=hdr_ts["is_timestamp_ambiguous"],
                timestamp_uncertainty_note="Header timestamp only; transaction log replay is not performed.",
                warnings=[
                    "Registry transaction/recovery log identified. Header metadata extracted only; "
                    "transaction log recovery is NOT implemented."
                ],
                is_duplicate_source=is_duplicate_source,
                is_independent_corroboration_source=is_independent_corroboration_source,
            )
            return {
                "status": "PARTIAL",
                "artifact_type": "WINDOWS_REGISTRY_TX_LOG",
                "records": [rec],
                "summary": {
                    "registry_artifact_kind": "TRANSACTION_LOG",
                    "version": f"{maj_ver}.{min_ver}",
                    "is_dirty": is_dirty,
                    "recovery_performed": False,
                    "keys_parsed": 0,
                    "values_parsed": 0,
                    "total_records": 1,
                },
                "warnings": rec["warnings"],
            }

        # STRICT SECURITY GUARD: SAM hives NEVER fall through to generic nk/vk extraction
        # (prevents any accidental exposure of V/F credential blobs or password hashes).
        role_early = f"{fname_l} {(hive_name or '').lower()}"
        if "sam" in role_early and "security" not in role_early:
            from app.parsers.windows.sam_metadata_parser import extract_sam_safe_account_metadata
            sam_intel = extract_sam_safe_account_metadata(raw_bytes)
            sam_records: List[Dict[str, Any]] = []
            for idx, acct in enumerate(sam_intel.get("accounts") or []):
                sam_records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=idx,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="REGISTRY_SAM_ACCOUNT_METADATA",
                        raw_value={"rid": acct["rid"], "account_name": acct["account_name"]},
                        source_reference=f"SAM\\Domains\\Account\\Users\\{acct['rid']:08X}",
                        parsed_fields=acct,
                        timestamp=acct.get("key_last_write_utc"),
                        timestamp_timezone="UTC" if acct.get("key_last_write_utc") else "NONE",
                        timestamp_precision="MICROSECOND" if acct.get("key_last_write_utc") else "NONE",
                        timestamp_source="REGISTRY_KEY_LAST_WRITE" if acct.get("key_last_write_utc") else "NONE",
                        is_timestamp_ambiguous=True,
                        timestamp_uncertainty_note="Key last-write timestamp only; password hashes/secrets excluded by allow-list.",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
            return {
                "status": "PARTIAL",
                "artifact_type": cls.artifact_type,
                "header": {
                    "version": f"{maj_ver}.{min_ver}",
                    "sequence_primary": seq1,
                    "sequence_secondary": seq2,
                    "is_dirty": is_dirty,
                    "embedded_hive_name": hive_name,
                    "hive_bins_size": bins_size,
                    "header_last_write_utc": hdr_ts["timestamp_utc"],
                },
                "records": sam_records,
                "sam_safe_metadata": sam_intel,
                "summary": {
                    "registry_artifact_kind": "SAM_ALLOWLIST_ONLY",
                    "accounts_count": len(sam_records),
                    "password_hashes_extracted": False,
                    "total_records": len(sam_records),
                },
                "warnings": [
                    "SAM hive parsed strictly in allow-list mode; password hashes and credential blobs are NEVER read or emitted."
                ],
            }

        if len(raw_bytes) < HBIN_START_OFFSET + 32 or raw_bytes[HBIN_START_OFFSET : HBIN_START_OFFSET + 4] != HBIN_MAGIC:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Missing or invalid 'hbin' block at offset 0x1000."],
            }

        bins_end = min(len(raw_bytes), HBIN_START_OFFSET + max(bins_size, len(raw_bytes) - HBIN_START_OFFSET))

        def _cell_slice(rel_off: int) -> Optional[Tuple[int, int]]:
            if rel_off == 0xFFFFFFFF or rel_off < 0:
                return None
            abs_off = HBIN_START_OFFSET + rel_off
            if abs_off + 4 > bins_end:
                return None
            cell_size_signed = struct.unpack_from("<i", raw_bytes, abs_off)[0]
            cell_size = abs(cell_size_signed)
            if cell_size < 4 or abs_off + cell_size > len(raw_bytes):
                return None
            return abs_off + 4, abs_off + cell_size

        def _read_subkey_offsets(list_rel_off: int, depth: int = 0) -> List[int]:
            if depth > 6:
                return []
            c = _cell_slice(list_rel_off)
            if not c:
                return []
            start, end = c
            if end - start < 4:
                return []
            lsig = raw_bytes[start : start + 2]
            count = struct.unpack_from("<H", raw_bytes, start + 2)[0]
            out: List[int] = []
            pos = start + 4
            if lsig in (b"lf", b"lh"):
                for _ in range(count):
                    if pos + 8 > end:
                        break
                    out.append(struct.unpack_from("<I", raw_bytes, pos)[0])
                    pos += 8
            elif lsig == b"li":
                for _ in range(count):
                    if pos + 4 > end:
                        break
                    out.append(struct.unpack_from("<I", raw_bytes, pos)[0])
                    pos += 4
            elif lsig == b"ri":
                for _ in range(count):
                    if pos + 4 > end:
                        break
                    sub_list_off = struct.unpack_from("<I", raw_bytes, pos)[0]
                    out.extend(_read_subkey_offsets(sub_list_off, depth + 1))
                    pos += 4
            return out

        records: List[Dict[str, Any]] = []
        visited_keys: set[int] = set()
        keys_parsed = 0
        values_parsed = 0
        db_big_data_skipped = 0
        redacted_values = 0
        category_counts: Dict[str, int] = {}
        keys_capped = False
        values_capped = False

        # Iterative DFS traversal (avoids recursion limit on deep hives)
        stack: List[Tuple[int, str]] = [(root_cell_off, "")]
        record_idx = 0

        while stack:
            if keys_parsed >= max_keys:
                keys_capped = True
                break
            nk_rel, parent_path = stack.pop()
            if nk_rel in visited_keys:
                continue
            visited_keys.add(nk_rel)

            c = _cell_slice(nk_rel)
            if not c:
                warnings.append(f"Invalid or out-of-bounds nk cell offset 0x{nk_rel:X}.")
                continue
            start, end = c
            if end - start < 76 or raw_bytes[start : start + 2] != b"nk":
                continue

            nk_flags = struct.unpack_from("<H", raw_bytes, start + 2)[0]
            nk_ft = struct.unpack_from("<Q", raw_bytes, start + 4)[0]
            subkey_cnt = struct.unpack_from("<I", raw_bytes, start + 20)[0]
            subkey_list_off = struct.unpack_from("<I", raw_bytes, start + 28)[0]
            value_cnt = struct.unpack_from("<I", raw_bytes, start + 36)[0]
            value_list_off = struct.unpack_from("<I", raw_bytes, start + 40)[0]
            name_len = struct.unpack_from("<H", raw_bytes, start + 72)[0]

            name_bytes = raw_bytes[start + 76 : min(end, start + 76 + name_len)]
            if nk_flags & 0x0020:  # KEY_COMP_NAME (ASCII/cp1252)
                key_name = name_bytes.decode("cp1252", errors="replace")
            else:
                key_name = name_bytes.decode("utf-16-le", errors="replace")

            key_path = f"{parent_path}\\{key_name}" if parent_path else key_name
            key_ts = filetime_to_timestamp_info(nk_ft, "REGISTRY_KEY_LAST_WRITE_TIME")
            category = _classify_key_category(key_path)
            category_counts[category] = category_counts.get(category, 0) + 1
            keys_parsed += 1

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=record_idx,
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type="REGISTRY_KEY",
                    raw_value={"cell_offset": f"0x{HBIN_START_OFFSET + nk_rel:X}", "flags_hex": f"0x{nk_flags:04X}"},
                    source_reference=f"{key_path} (offset 0x{HBIN_START_OFFSET + nk_rel:X})",
                    parsed_fields={
                        "registry_artifact_kind": "PRIMARY_HIVE",
                        "key_path": key_path,
                        "key_name": key_name,
                        "category": category,
                        "subkey_count": subkey_cnt,
                        "value_count": value_cnt,
                        "key_last_write_time_utc": key_ts["timestamp_utc"],
                    },
                    timestamp=key_ts["timestamp_utc"],
                    timestamp_raw=key_ts["timestamp_raw"],
                    timestamp_timezone=key_ts["timestamp_timezone"],
                    timestamp_precision=key_ts["timestamp_precision"],
                    timestamp_source=key_ts["timestamp_source"],
                    is_timestamp_ambiguous=key_ts["is_timestamp_ambiguous"],
                    timestamp_uncertainty_note=(
                        "Registry KEY last-write time only — NOT an individual value modification timestamp."
                    ),
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )
            record_idx += 1

            # Parse values attached to this key
            if value_cnt > 0 and value_list_off != 0xFFFFFFFF and not values_capped:
                vl = _cell_slice(value_list_off)
                if vl:
                    vl_s, vl_e = vl
                    for vi in range(value_cnt):
                        if values_parsed >= max_values:
                            values_capped = True
                            break
                        vp = vl_s + vi * 4
                        if vp + 4 > vl_e:
                            break
                        vk_rel = struct.unpack_from("<I", raw_bytes, vp)[0]
                        vc = _cell_slice(vk_rel)
                        if not vc:
                            continue
                        vs, ve = vc
                        if ve - vs < 20 or raw_bytes[vs : vs + 2] != b"vk":
                            continue
                        v_name_len = struct.unpack_from("<H", raw_bytes, vs + 2)[0]
                        v_data_len_raw = struct.unpack_from("<I", raw_bytes, vs + 4)[0]
                        v_data_off = struct.unpack_from("<I", raw_bytes, vs + 8)[0]
                        v_type = struct.unpack_from("<I", raw_bytes, vs + 12)[0]
                        v_flags = struct.unpack_from("<H", raw_bytes, vs + 16)[0]

                        if v_name_len == 0:
                            val_name = "(Default)"
                        else:
                            nb = raw_bytes[vs + 20 : min(ve, vs + 20 + v_name_len)]
                            val_name = nb.decode("cp1252" if (v_flags & 0x0001) else "utf-16-le", errors="replace")

                        is_inline = bool(v_data_len_raw & 0x80000000)
                        data_len = v_data_len_raw & 0x7FFFFFFF
                        val_warnings: List[str] = []
                        if is_inline:
                            val_bytes = raw_bytes[vs + 8 : vs + 8 + min(data_len, 4)]
                        elif data_len == 0:
                            val_bytes = b""
                        else:
                            dc = _cell_slice(v_data_off)
                            if dc and dc[1] - dc[0] >= 2 and raw_bytes[dc[0] : dc[0] + 2] == b"db":
                                val_bytes = b""
                                db_big_data_skipped += 1
                                val_warnings.append("Big-data ('db') registry cell not expanded in stdlib parser.")
                            elif dc:
                                val_bytes = raw_bytes[dc[0] : min(dc[1], dc[0] + min(data_len, 4096))]
                            else:
                                val_bytes = b""
                                val_warnings.append(f"Value data cell offset 0x{v_data_off:X} out of bounds.")

                        decoded_val, was_redacted = _decode_value_data(v_type, val_bytes, val_name, key_path)
                        if was_redacted:
                            redacted_values += 1

                        decoded_rot13: Optional[str] = None
                        if category == "USER_ASSIST" and val_name not in ("(Default)", "Version"):
                            try:
                                decoded_rot13 = codecs.decode(val_name, "rot_13")
                            except Exception:
                                decoded_rot13 = None

                        values_parsed += 1
                        records.append(
                            cls.build_record(
                                case_id=case_id,
                                evidence_id=evidence_id,
                                record_index=record_idx,
                                source_path=source_path,
                                evidence_sha256=evidence_sha256,
                                record_type="REGISTRY_VALUE",
                                raw_value={
                                    "value_name": val_name,
                                    "value_type_code": v_type,
                                    "data_size_bytes": data_len,
                                    "redacted": was_redacted,
                                },
                                source_reference=f"{key_path}\\{val_name}",
                                parsed_fields={
                                    "key_path": key_path,
                                    "category": category,
                                    "value_name": val_name,
                                    "value_name_rot13_decoded": decoded_rot13,
                                    "value_type": REG_TYPES.get(v_type, f"REG_TYPE_{v_type}"),
                                    "value_data": decoded_val,
                                    "data_size_bytes": data_len,
                                    "was_redacted": was_redacted,
                                    "key_last_write_time_utc": key_ts["timestamp_utc"],
                                },
                                # Do NOT fabricate value modification timestamps — reference key last-write only!
                                timestamp=None,
                                timestamp_raw=key_ts["timestamp_raw"],
                                timestamp_timezone="NONE",
                                timestamp_precision="NONE",
                                timestamp_source="NONE",
                                is_timestamp_ambiguous=True,
                                timestamp_uncertainty_note=(
                                    "Individual registry values do not store independent modification timestamps; "
                                    "parent key last-write time is preserved in parsed_fields.key_last_write_time_utc."
                                ),
                                warnings=val_warnings,
                                is_duplicate_source=is_duplicate_source,
                                is_independent_corroboration_source=is_independent_corroboration_source,
                            )
                        )
                        record_idx += 1

            # Enqueue subkeys (reverse so DFS order stays deterministic)
            if subkey_cnt > 0 and subkey_list_off != 0xFFFFFFFF:
                sub_offsets = _read_subkey_offsets(subkey_list_off)
                for so in reversed(sub_offsets):
                    if so not in visited_keys:
                        stack.append((so, key_path))

        if keys_capped:
            warnings.append(f"Key traversal capped at max_keys={max_keys}; hive parse is PARTIAL.")
        if values_capped:
            warnings.append(f"Value traversal capped at max_values={max_values}; hive parse is PARTIAL.")
        if db_big_data_skipped:
            warnings.append(f"Skipped {db_big_data_skipped} big-data ('db') value cell(s).")

        status = "PARTIAL" if (keys_capped or values_capped or is_dirty or db_big_data_skipped) else (
            "PARSED_WITH_WARNINGS" if warnings else "PARSED"
        )
        result: Dict[str, Any] = {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "version": f"{maj_ver}.{min_ver}",
                "sequence_primary": seq1,
                "sequence_secondary": seq2,
                "is_dirty": is_dirty,
                "embedded_hive_name": hive_name,
                "hive_bins_size": bins_size,
                "header_last_write_utc": hdr_ts["timestamp_utc"],
            },
            "records": records,
            "summary": {
                "registry_artifact_kind": "PRIMARY_HIVE",
                "keys_parsed": keys_parsed,
                "values_parsed": values_parsed,
                "redacted_values": redacted_values,
                "db_big_data_skipped": db_big_data_skipped,
                "keys_capped": keys_capped,
                "values_capped": values_capped,
                "category_counts": dict(sorted(category_counts.items())),
                "total_records": len(records),
            },
            "warnings": warnings,
        }

        # Additive Milestone 2C.1/2C.2 targeted intelligence for SYSTEM, SOFTWARE & SAM hives
        role_hint = f"{fname_l} {(hive_name or '').lower()}"
        if "sam" in role_hint and "security" not in role_hint:
            from app.parsers.windows.sam_metadata_parser import extract_sam_safe_account_metadata
            sam_intel = extract_sam_safe_account_metadata(raw_bytes)
            if sam_intel.get("valid"):
                result["sam_safe_metadata"] = sam_intel
        elif "system" in role_hint:
            from app.parsers.windows.system_registry_intel import extract_system_hive_intelligence
            sys_intel = extract_system_hive_intelligence(raw_bytes)
            if sys_intel.get("valid"):
                result["system_intelligence"] = sys_intel
        elif "software" in role_hint:
            from app.parsers.windows.system_registry_intel import extract_software_hive_intelligence
            sw_intel = extract_software_hive_intelligence(raw_bytes)
            if sw_intel.get("valid"):
                result["software_intelligence"] = sw_intel

        return result
