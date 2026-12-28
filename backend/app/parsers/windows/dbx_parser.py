"""
Outlook Express DBX v5 Forensic Parser (Phase 4).

Pure standard-library parser for Microsoft Outlook Express 5/6 '.dbx' files
(magic 0xCFAD12FE).
Evaluated against libdbx/readpst/pydbx: none installed in backend/venv (Python 3.14.11),
and PyPI is unavailable offline in the sandbox.

Extracts:
- Store classification: EMAIL_STORE, NEWSGROUP_STORE, FOLDER_METADATA,
  DELETED_ITEMS, OUTBOX, OFFLINE_CACHE
- B-tree indexed metadata (Folder names/counts in Folders.dbx; message info in mail/news DBX)
- Chained message data blocks parsed passively with stdlib email.parser (no HTML rendering,
  no attachment execution)
- Message-ID, Subject, From, To, Newsgroups, Date (RFC 2822 raw + UTC), References/In-Reply-To,
  plain-text body preview (credential-redacted), and attachment metadata

Forensic rules:
- Presence of a newsgroup message does NOT prove the device user authored it.
- Attachments are recorded as metadata only — never extracted or executed.
"""
from __future__ import annotations

from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

OE_DBX_MAGIC = b"\xcf\xad\x12\xfe"
OE_FOLDERS_CLSID_PREFIX = bytes.fromhex("c6fd746f66e3")
OE_MESSAGES_CLSID_PREFIX = bytes.fromhex("c5fd746f66e3")

# DBX header offsets (OE5/OE6 specification)
OFF_MSG_INFO_COUNT = 0xC4
OFF_MSG_INFO_ROOT = 0xE4

_SECRET_LINE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|authorization)\s*[:=]\s*\S+"
)


def _classify_dbx_store(file_name: str, clsid: bytes) -> str:
    fl = (file_name or "").lower()
    if fl == "folders.dbx" or clsid.startswith(OE_FOLDERS_CLSID_PREFIX):
        return "FOLDER_METADATA"
    if fl == "deleted items.dbx":
        return "DELETED_ITEMS"
    if fl == "outbox.dbx":
        return "OUTBOX"
    if fl == "offline.dbx":
        return "OFFLINE_CACHE"
    if fl in ("inbox.dbx", "sent items.dbx", "drafts.dbx"):
        return "EMAIL_STORE"
    # Usenet newsgroup stores typically follow hierarchical dot naming (alt.*, free.*, comp.*)
    if "." in fl.removesuffix(".dbx"):
        return "NEWSGROUP_STORE"
    return "EMAIL_STORE"


def _parse_rfc2822_date(raw_date: Optional[str]) -> Dict[str, Any]:
    if not raw_date or not raw_date.strip():
        return {
            "timestamp_utc": None,
            "timestamp_raw": None,
            "timestamp_timezone": "NONE",
            "timestamp_precision": "NONE",
            "is_timestamp_ambiguous": False,
        }
    clean = raw_date.strip()
    try:
        dt = parsedate_to_datetime(clean)
        if dt.tzinfo is None:
            return {
                "timestamp_utc": None,
                "timestamp_raw": clean,
                "timestamp_timezone": "UNKNOWN",
                "timestamp_precision": "SECOND",
                "is_timestamp_ambiguous": True,
            }
        dt_utc = dt.astimezone(timezone.utc)
        return {
            "timestamp_utc": dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "timestamp_raw": clean,
            "timestamp_timezone": "UTC",
            "timestamp_precision": "SECOND",
            "is_timestamp_ambiguous": False,
        }
    except (TypeError, ValueError, IndexError):
        return {
            "timestamp_utc": None,
            "timestamp_raw": clean,
            "timestamp_timezone": "UNKNOWN",
            "timestamp_precision": "UNKNOWN",
            "is_timestamp_ambiguous": True,
        }


def _read_chained_data(buf: bytes, start_off: int, max_bytes: int = 262144) -> Tuple[bytes, bool]:
    """Follows OE DBX linked 16-byte-header data blocks safely with cycle and size caps."""
    chunks: List[bytes] = []
    total = 0
    pos = start_off
    visited: set[int] = set()
    truncated = False

    while pos and pos not in visited and pos + 16 <= len(buf):
        visited.add(pos)
        _marker, _blk_sz, used_sz, next_off = struct.unpack_from("<IIII", buf, pos)
        if used_sz == 0 or used_sz > 65536 or pos + 16 + used_sz > len(buf):
            truncated = True
            break
        remaining = max_bytes - total
        if remaining <= 0:
            truncated = True
            break
        take = min(used_sz, remaining)
        chunks.append(buf[pos + 16 : pos + 16 + take])
        total += take
        if take < used_sz:
            truncated = True
            break
        pos = next_off

    return b"".join(chunks), truncated


def _read_indexed_info(buf: bytes, info_off: int) -> Tuple[Dict[int, Any], Optional[int]]:
    """Reads an OE DBX IndexedInfo block returning ({index_id: raw_value}, marker_or_none)."""
    fields: Dict[int, Any] = {}
    if not info_off or info_off + 12 > len(buf):
        return fields, None
    marker, body_len, _total_len, count = struct.unpack_from("<IIIB", buf, info_off)
    if marker != info_off or body_len > 65536 or info_off + 12 + body_len > len(buf):
        return fields, None
    # Count is 1 byte at offset +12; 3 reserved bytes follow, entries start at +16?
    # Standard OE DBX IndexedInfo header: marker(4), body_len(4), total_len(2), count(1), changes(1)
    # Wait: total_len is uint16 at +8, count is uint8 at +10, changes is uint8 at +11 => entries start at +12!
    entry_count = buf[info_off + 10]
    entries_start = info_off + 12
    data_start = entries_start + entry_count * 4
    data_end = min(len(buf), info_off + 12 + body_len)

    if data_start > data_end:
        return fields, marker

    for i in range(entry_count):
        val = struct.unpack_from("<I", buf, entries_start + i * 4)[0]
        idx = val & 0x7F
        is_direct = bool(val & 0x80)
        payload = val >> 8
        if is_direct:
            fields[idx | 0x80] = payload
        else:
            abs_p = data_start + payload
            if abs_p < data_end:
                # Most indirect fields are null-terminated strings, except FILETIME (8B) for idx 0x04 / 0x10
                if idx in (0x04, 0x10, 0x12) and abs_p + 8 <= data_end:
                    ft_val = struct.unpack_from("<Q", buf, abs_p)[0]
                    fields[idx] = ft_val
                else:
                    nul = buf.find(b"\x00", abs_p, data_end)
                    end_p = nul if nul != -1 else data_end
                    fields[idx] = buf[abs_p:end_p]
    return fields, marker


def _traverse_btree(buf: bytes, root_off: int, max_entries: int = 2000) -> Tuple[List[int], List[str]]:
    """Iteratively walks DBX B-tree nodes collecting IndexedInfo pointers safely."""
    warnings: List[str] = []
    info_ptrs: List[int] = []
    visited_nodes: set[int] = set()
    stack: List[int] = [root_off] if root_off else []

    while stack and len(info_ptrs) < max_entries:
        node_off = stack.pop()
        if not node_off or node_off in visited_nodes:
            continue
        if node_off + 24 > len(buf):
            warnings.append(f"DBX B-tree node offset 0x{node_off:X} out of bounds.")
            continue
        visited_nodes.add(node_off)

        marker, _unk, child_ptr, _parent_ptr, _node_id, entry_count = struct.unpack_from("<IIIIBB", buf, node_off)
        # Note: standard OE DBX node header is 24 bytes:
        # +0 marker(4), +4 unk(4), +8 child_ptr(4), +12 parent_ptr(4), +16 node_id(1), +17 entry_count(1)...
        if marker != node_off or entry_count > 64:
            continue
        if child_ptr and child_ptr not in visited_nodes:
            stack.append(child_ptr)

        pos = node_off + 24
        for _ in range(entry_count):
            if pos + 12 > len(buf):
                break
            info_ptr, sub_node_ptr, _sub_count = struct.unpack_from("<III", buf, pos)
            pos += 12
            if info_ptr:
                info_ptrs.append(info_ptr)
            if sub_node_ptr and sub_node_ptr not in visited_nodes:
                stack.append(sub_node_ptr)

    return info_ptrs, warnings


def _decode_str(val: Any) -> Optional[str]:
    if isinstance(val, (bytes, bytearray)):
        txt = val.decode("cp1252", errors="replace").strip()
        return txt or None
    if isinstance(val, str):
        return val.strip() or None
    return None


def _parse_email_bytes(raw_msg: bytes) -> Dict[str, Any]:
    """Parses RFC 2822 message stream passively without rendering HTML or executing attachments."""
    msg = BytesParser(policy=policy.compat32).parsebytes(raw_msg)
    body_preview = ""
    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            cdisp = str(part.get("Content-Disposition") or "")
            ctype = part.get_content_type() or "application/octet-stream"
            fname = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            if fname or "attachment" in cdisp.lower():
                attachments.append({
                    "filename": fname or "unnamed_attachment",
                    "content_type": ctype,
                    "size_bytes": len(payload),
                    "executed": False,
                })
            elif ctype == "text/plain" and not body_preview:
                charset = part.get_content_charset() or "cp1252"
                body_preview = payload.decode(charset, errors="replace")[:500]
    else:
        payload = msg.get_payload(decode=True) or b""
        ctype = msg.get_content_type() or "text/plain"
        if ctype == "text/plain":
            charset = msg.get_content_charset() or "cp1252"
            body_preview = payload.decode(charset, errors="replace")[:500]
        else:
            body_preview = f"[Passive non-plaintext body ({ctype}, {len(payload)} bytes); active HTML/content NOT rendered.]"

    body_preview = _SECRET_LINE_RE.sub(lambda m: m.group(0).split(":", 1)[0].split("=", 1)[0] + ": <REDACTED>", body_preview)
    return {
        "message_id": _decode_str(msg.get("Message-ID")),
        "subject": _decode_str(msg.get("Subject")),
        "from": _decode_str(msg.get("From")),
        "to": _decode_str(msg.get("To")),
        "cc": _decode_str(msg.get("Cc")),
        "newsgroups": _decode_str(msg.get("Newsgroups")),
        "date_raw": _decode_str(msg.get("Date")),
        "references": _decode_str(msg.get("References")),
        "in_reply_to": _decode_str(msg.get("In-Reply-To")),
        "body_preview": body_preview.strip() or None,
        "attachments": attachments,
    }


class OutlookExpressDbxParser(BaseWindowsParser):
    """Pure-stdlib parser for Outlook Express DBX v5 message/newsgroup/folder stores."""

    parser_name = "OutlookExpressDbxParser"
    artifact_type = "OUTLOOK_EXPRESS_DBX"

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
        max_records: int = 1000,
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
                "warnings": [f"DBX file truncated ({len(raw_bytes)} < 256 bytes)."],
            }

        if not raw_bytes.startswith(OE_DBX_MAGIC):
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": ["Missing Outlook Express DBX magic bytes (0xCFAD12FE)."],
            }

        clsid = raw_bytes[4:20]
        store_kind = _classify_dbx_store(file_name, clsid)
        declared_count = struct.unpack_from("<I", raw_bytes, OFF_MSG_INFO_COUNT)[0]
        btree_root = struct.unpack_from("<I", raw_bytes, OFF_MSG_INFO_ROOT)[0]

        info_ptrs, tree_warnings = _traverse_btree(raw_bytes, btree_root, max_entries=max_records)
        warnings.extend(tree_warnings)

        records: List[Dict[str, Any]] = []
        truncated_bodies = 0
        attachments_total = 0

        for idx, info_off in enumerate(info_ptrs):
            info, valid_marker = _read_indexed_info(raw_bytes, info_off)
            if valid_marker is None:
                continue

            if store_kind == "FOLDER_METADATA":
                folder_name = _decode_str(info.get(0x02))
                folder_file = _decode_str(info.get(0x03))
                msg_count = info.get(0x88) if isinstance(info.get(0x88), int) else (
                    info.get(0x08) if isinstance(info.get(0x08), int) else None
                )
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=len(records),
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="DBX_FOLDER_RECORD",
                        raw_value={"info_offset": f"0x{info_off:X}", "folder_name": folder_name},
                        source_reference=f"Offset 0x{info_off:X} (Folder #{idx})",
                        parsed_fields={
                            "store_kind": store_kind,
                            "folder_name": folder_name,
                            "backing_file": folder_file,
                            "message_count": msg_count,
                        },
                        timestamp=None,
                        timestamp_raw=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=False,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
                continue

            # Message / newsgroup record
            body_ptr = info.get(0x84) if isinstance(info.get(0x84), int) else 0
            idx_subject = _decode_str(info.get(0x05)) or _decode_str(info.get(0x08))
            idx_msg_id = _decode_str(info.get(0x07))
            idx_from = _decode_str(info.get(0x0D)) or _decode_str(info.get(0x09))
            idx_to = _decode_str(info.get(0x0C)) or _decode_str(info.get(0x0E))
            idx_refs = _decode_str(info.get(0x0A))
            idx_acct = _decode_str(info.get(0x14)) or _decode_str(info.get(0x12))
            idx_ft = info.get(0x04) if isinstance(info.get(0x04), int) else 0

            parsed_msg: Dict[str, Any] = {}
            rec_warnings: List[str] = []
            if body_ptr and body_ptr + 16 <= len(raw_bytes):
                msg_bytes, body_trunc = _read_chained_data(raw_bytes, body_ptr)
                if body_trunc:
                    truncated_bodies += 1
                    rec_warnings.append("Message data block chain truncated or exceeded 256 KB preview limit.")
                if msg_bytes:
                    parsed_msg = _parse_email_bytes(msg_bytes)
                    attachments_total += len(parsed_msg.get("attachments") or [])

            date_meta = _parse_rfc2822_date(parsed_msg.get("date_raw"))
            if not date_meta["timestamp_utc"] and idx_ft:
                ft_info = filetime_to_timestamp_info(idx_ft, "DBX_INDEX_MESSAGE_FILETIME")
                date_meta = {
                    "timestamp_utc": ft_info["timestamp_utc"],
                    "timestamp_raw": ft_info["timestamp_raw"],
                    "timestamp_timezone": ft_info["timestamp_timezone"],
                    "timestamp_precision": ft_info["timestamp_precision"],
                    "is_timestamp_ambiguous": ft_info["is_timestamp_ambiguous"],
                }

            rec_type = (
                "DBX_NEWSGROUP_MESSAGE"
                if store_kind == "NEWSGROUP_STORE"
                else f"DBX_{store_kind}_MESSAGE"
            )
            notes = (
                "Newsgroup message stored locally does NOT prove the device user authored it."
                if store_kind == "NEWSGROUP_STORE"
                else None
            )
            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=len(records),
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type=rec_type,
                    raw_value={
                        "info_offset": f"0x{info_off:X}",
                        "body_offset": f"0x{body_ptr:X}" if body_ptr else None,
                    },
                    source_reference=f"Offset 0x{info_off:X} (Record #{idx})",
                    parsed_fields={
                        "store_kind": store_kind,
                        "message_id": parsed_msg.get("message_id") or idx_msg_id,
                        "subject": parsed_msg.get("subject") or idx_subject,
                        "sender": parsed_msg.get("from") or idx_from,
                        "recipients": parsed_msg.get("to") or idx_to,
                        "cc": parsed_msg.get("cc"),
                        "newsgroups": parsed_msg.get("newsgroups") or (file_name.removesuffix(".dbx") if store_kind == "NEWSGROUP_STORE" else None),
                        "account_reference": idx_acct,
                        "references": parsed_msg.get("references") or idx_refs,
                        "in_reply_to": parsed_msg.get("in_reply_to"),
                        "date_raw": date_meta["timestamp_raw"],
                        "body_preview": parsed_msg.get("body_preview"),
                        "attachments": parsed_msg.get("attachments") or [],
                        "authorship_note": notes,
                    },
                    timestamp=date_meta["timestamp_utc"],
                    timestamp_raw=date_meta["timestamp_raw"],
                    timestamp_timezone=date_meta["timestamp_timezone"],
                    timestamp_precision=date_meta["timestamp_precision"],
                    timestamp_source="DBX_MESSAGE_HEADER" if parsed_msg.get("date_raw") else "DBX_INDEX_FILETIME",
                    is_timestamp_ambiguous=date_meta["is_timestamp_ambiguous"],
                    timestamp_uncertainty_note="Email/newsgroup Date headers are sender-supplied and may reflect forged or skewed clocks.",
                    warnings=rec_warnings,
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )

        if declared_count > 0 and len(records) < min(declared_count, max_records):
            warnings.append(
                f"Extracted {len(records)} record(s) vs header count {declared_count} (store may use alternate node layout or deleted/compacted slots)."
            )
            status = "PARTIAL"
        elif declared_count > max_records:
            warnings.append(f"Record extraction capped at max_records={max_records}.")
            status = "PARTIAL"
        elif warnings or truncated_bodies:
            status = "PARSED_WITH_WARNINGS"
        else:
            status = "PARSED"

        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": {
                "store_kind": store_kind,
                "clsid_hex": clsid.hex().upper(),
                "declared_entry_count": declared_count,
                "btree_root_offset": f"0x{btree_root:X}",
            },
            "records": records,
            "summary": {
                "store_kind": store_kind,
                "declared_entry_count": declared_count,
                "records_extracted": len(records),
                "attachments_metadata_count": attachments_total,
                "truncated_bodies": truncated_bodies,
                "total_records": len(records),
            },
            "warnings": warnings,
        }
