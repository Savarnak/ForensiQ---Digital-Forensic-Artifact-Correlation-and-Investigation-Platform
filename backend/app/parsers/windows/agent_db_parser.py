"""
Forte Agent Newsgroup Database & Error Log Parser (Phase 8D, Milestone 2C.3).

IMPORTANT FORENSIC HONESTY:
- Forte Agent uses a proprietary binary storage format for *.DAT / *.IDX pairs.
- Full proprietary block-table reconstruction is NOT fabricated or claimed.
- For numbered *.DAT stores, this parser performs explicitly labeled PARTIAL
  extraction of structurally intact RFC-822/NNTP header blocks (Message-ID,
  Subject, From, Date, Newsgroups, References) with exact byte offsets.
- All downloaded newsgroup headers are classified as DOWNLOADED_NEWSGROUP_CONTENT
  — NEVER as authored messages of the account holder without corroboration.
- GROUPS.DAT is classified as SERVER_NEWSGROUP_CATALOG (not user subscriptions).
- Backup files (*.BAK) are flagged for deduplication without discarding provenance.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.parsers.windows import BaseWindowsParser

_MSG_BLOCK_RE = re.compile(
    rb"(?:^|[\x00\r\n])((?:(?:Message-ID|From|Subject|Date|Newsgroups|References|Path|Organization|X-[A-Za-z0-9\-]+):[^\r\n]{0,500}\r?\n){2,})",
    re.IGNORECASE | re.MULTILINE,
)
_HDR_LINE_RE = re.compile(r"^([A-Za-z0-9\-]+):\s*(.*)$")
_ERRORLOG_LINE_RE = re.compile(r"^(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M)\s+(.+)$")
_SENSITIVE_HDRS = ("authorization", "x-auth", "cookie", "set-cookie", "password", "proxy-authorization")


class ForteAgentDbParser(BaseWindowsParser):
    """Explicitly labeled partial parser for Forte Agent newsgroup DAT/catalog/errorlog files."""

    parser_name = "ForteAgentDbParser"
    parser_version = "1.0.0"
    artifact_type = "FORTE_AGENT_DATABASE"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "unknown.dat",
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        src = source_path or file_name
        fname_l = file_name.lower()
        is_backup = fname_l.endswith(".bak")

        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "is_backup": is_backup},
                "warnings": ["Zero-byte Forte Agent file."],
            }

        # 1. errorlog.txt — timestamped Winsock / NNTP error entries (UNKNOWN_LOCAL)
        if fname_l == "errorlog.txt":
            text = raw_bytes.decode("cp1252", errors="replace")
            records: List[Dict[str, Any]] = []
            hosts: set[str] = set()
            for idx, line in enumerate(text.splitlines(), start=1):
                line = line.strip()
                if not line:
                    continue
                m = _ERRORLOG_LINE_RE.match(line)
                raw_ts, msg = (m.group(1), m.group(2)) if m else (None, line)
                hm = re.search(r"Looking up ([a-z0-9.\-]+)", msg, re.I)
                if hm:
                    hosts.add(hm.group(1).rstrip(".").lower())
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=idx - 1,
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="AGENT_ERROR_LOG_ENTRY",
                        raw_value=line,
                        source_reference=f"{file_name}:line {idx}",
                        parsed_fields={
                            "message": msg,
                            "referenced_host": hm.group(1).rstrip(".").lower() if hm else None,
                            "classification": "APPLICATION_ERROR_LOG",
                        },
                        timestamp=None,
                        timestamp_raw=raw_ts,
                        timestamp_timezone="UNKNOWN_LOCAL",
                        timestamp_precision="SECOND" if raw_ts else "NONE",
                        timestamp_source="AGENT_ERRORLOG_LOCAL_TEXT" if raw_ts else "NONE",
                        is_timestamp_ambiguous=True,
                        timestamp_uncertainty_note="Forte Agent errorlog.txt records local time without explicit timezone.",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "records": records,
                "summary": {
                    "agent_artifact_kind": "ERROR_LOG",
                    "total_records": len(records),
                    "referenced_hosts": sorted(hosts),
                    "is_backup": False,
                },
                "warnings": [],
            }

        # 2. GROUPS.DAT / GRPDAT.BAK — server newsgroup catalog (NOT user subscriptions!)
        if fname_l in ("groups.dat", "grpdat.bak"):
            lines = [ln.strip() for ln in raw_bytes.decode("cp1252", errors="replace").splitlines() if ln.strip()]
            return {
                "status": "PARSED",
                "artifact_type": cls.artifact_type,
                "records": [
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=0,
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="AGENT_NEWSGROUP_CATALOG_SUMMARY",
                        raw_value={"entry_count": len(lines), "is_backup": is_backup},
                        source_reference=f"{file_name}:lines 1..{len(lines)}",
                        parsed_fields={
                            "agent_artifact_kind": "SERVER_NEWSGROUP_CATALOG",
                            "newsgroup_count": len(lines),
                            "is_backup": is_backup,
                            "interpretation_warning": (
                                "GROUPS.DAT lists available newsgroups downloaded from a news server — "
                                "it does NOT mean the user subscribed to or read all listed groups."
                            ),
                        },
                        timestamp=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="NONE",
                        is_timestamp_ambiguous=True,
                        is_duplicate_source=(is_duplicate_source or is_backup),
                        is_independent_corroboration_source=(is_independent_corroboration_source and not is_backup),
                    )
                ],
                "summary": {
                    "agent_artifact_kind": "SERVER_NEWSGROUP_CATALOG",
                    "newsgroup_count": len(lines),
                    "is_backup": is_backup,
                    "total_records": 1,
                },
                "warnings": ["Backup file; deduplicate against GROUPS.DAT." if is_backup else "Server newsgroup catalog only; not user subscriptions."],
            }

        # 3. Numbered *.DAT binary message stores — explicitly PARTIAL RFC-822 header extraction
        if re.match(r"^[0-9a-f]{8}\.dat$", fname_l):
            records = []
            seen_msg_ids: set[str] = set()
            all_groups: set[str] = set()
            for match in _MSG_BLOCK_RE.finditer(raw_bytes):
                block_bytes = match.group(1)
                off = match.start(1)
                hdrs: Dict[str, str] = {}
                for raw_ln in block_bytes.decode("cp1252", errors="replace").splitlines():
                    hm = _HDR_LINE_RE.match(raw_ln.strip())
                    if not hm:
                        continue
                    hk, hv = hm.group(1).lower(), hm.group(2).strip()
                    if any(s in hk for s in _SENSITIVE_HDRS):
                        hdrs[hk] = "<REDACTED>"
                    else:
                        hdrs[hk] = hv

                msg_id = hdrs.get("message-id")
                if not msg_id and "subject" not in hdrs and "newsgroups" not in hdrs:
                    continue
                if msg_id and msg_id in seen_msg_ids:
                    continue
                if msg_id:
                    seen_msg_ids.add(msg_id)

                ng_list = [g.strip().lower() for g in hdrs.get("newsgroups", "").split(",") if g.strip()]
                all_groups.update(ng_list)
                refs = [r.strip() for r in re.findall(r"<[^>]+>", hdrs.get("references", ""))]

                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=len(records),
                        source_path=src,
                        evidence_sha256=evidence_sha256,
                        record_type="AGENT_NEWSGROUP_HEADER_PARTIAL",
                        raw_value={
                            "message_id": msg_id,
                            "newsgroups": ng_list,
                            "date_raw": hdrs.get("date"),
                        },
                        source_reference=f"{file_name}@0x{off:X}",
                        parsed_fields={
                            "message_id": msg_id,
                            "subject": hdrs.get("subject"),
                            "from_header": hdrs.get("from"),
                            "newsgroups": ng_list,
                            "is_cross_posted": len(ng_list) > 1,
                            "references": refs,
                            "date_raw": hdrs.get("date"),
                            "record_offset_hex": f"0x{off:X}",
                            "message_origin_class": "DOWNLOADED_NEWSGROUP_CONTENT",
                            "authorship_warning": (
                                "Downloaded Usenet/newsgroup header extracted from proprietary DAT store; "
                                "do NOT assume the local account holder authored this message."
                            ),
                        },
                        timestamp=None,
                        timestamp_raw=hdrs.get("date"),
                        timestamp_timezone="UNKNOWN",
                        timestamp_precision="UNKNOWN" if hdrs.get("date") else "NONE",
                        timestamp_source="RFC822_DATE_HEADER_RAW" if hdrs.get("date") else "NONE",
                        is_timestamp_ambiguous=True,
                        verification_status="PARTIAL_BINARY_RECOVERY",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )

            return {
                "status": "PARTIAL",
                "artifact_type": cls.artifact_type,
                "records": records,
                "summary": {
                    "agent_artifact_kind": "MESSAGE_STORE_DAT_PARTIAL",
                    "headers_extracted": len(records),
                    "unique_message_ids": len(seen_msg_ids),
                    "unique_newsgroups": sorted(all_groups),
                    "is_backup": is_backup,
                    "total_records": len(records),
                },
                "warnings": [
                    "Partial extraction of intact RFC-822/NNTP headers only; full proprietary "
                    "Forte Agent DAT/IDX block-table format is NOT claimed."
                ],
            }

        # 4. Unsupported binary index / metadata files (*.IDX, XPOST.DAT, RANGES.DAT, *.BAK)
        return {
            "status": "UNSUPPORTED",
            "artifact_type": cls.artifact_type,
            "records": [],
            "summary": {
                "agent_artifact_kind": "PROPRIETARY_BINARY_UNSUPPORTED",
                "file_size_bytes": len(raw_bytes),
                "is_backup": is_backup,
                "total_records": 0,
            },
            "warnings": [
                f"Proprietary Forte Agent binary file '{file_name}' has no validated full parser; "
                "preserved as metadata without fabricating internal structure."
            ],
        }
