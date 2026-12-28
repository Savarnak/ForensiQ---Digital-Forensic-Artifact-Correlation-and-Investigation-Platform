"""
mIRC Communication Log Parser (Phase 3).

Pure standard-library implementation extracting:
- Session start / session time / session ident / session close headers
- Channel names, IRC networks (from filename/headers), nicknames
- Chat messages, /me actions, joins, parts, quits, kicks, nick changes, topic/mode changes
- Raw timestamps and explicit unknown-timezone uncertainty (never fabricates UTC!)
- Source line references and duplicate-corroboration tracking
"""
from __future__ import annotations

from datetime import datetime, timedelta
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from app.parsers.windows import BaseWindowsParser

# Standard mIRC session header formats:
# "Session Start: Fri Aug 20 10:52:09 2004"
_SESSION_START_RE = re.compile(r"^Session Start:\s*(.+)$")
_SESSION_TIME_RE = re.compile(r"^Session Time:\s*(.+)$")
_SESSION_IDENT_RE = re.compile(r"^Session Ident:\s*(.+)$")
_SESSION_CLOSE_RE = re.compile(r"^Session Close:\s*(.+)$")
_SESSION_DATETIME_RE = re.compile(
    r"^[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})$"
)

# Leading bracketed line timestamp: "[10:52]" or "[10:52:09]"
_LINE_TS_RE = re.compile(r"^\[(\d{2}:\d{2}(?::\d{2})?)\]\s*(.*)$")

# mIRC event patterns after stripping optional [HH:MM(:SS)] timestamp
_CHAT_MSG_RE = re.compile(r"^<([@+%&~!]?[^>\s]+)>\s*(.*)$")
_NOTICE_RE = re.compile(r"^-([^-:\s]+)(?::([^\-]+))?-\s*(.*)$")
_ACTION_RE = re.compile(r"^\*\s+([^\s]+)\s+(.+)$")
_JOIN_RE = re.compile(r"^\*\s+([^\s]+)\s+\(([^)]+)\)\s+has joined\s+(\S+)", re.IGNORECASE)
_PART_RE = re.compile(r"^\*\s+([^\s]+)\s+\(([^)]+)\)\s+has left\s+(\S+)(?:\s+\((.*)\))?", re.IGNORECASE)
_QUIT_RE = re.compile(r"^\*\s+([^\s]+)\s+\(([^)]+)\)\s+Quit(?:\s+\((.*)\))?", re.IGNORECASE)
_NICK_RE = re.compile(r"^\*\s+([^\s]+)\s+is now known as\s+([^\s]+)", re.IGNORECASE)
_KICK_RE = re.compile(r"^\*\s+([^\s]+)\s+was kicked by\s+([^\s]+)(?:\s+\((.*)\))?", re.IGNORECASE)
_MODE_RE = re.compile(r"^\*\s+([^\s]+)\s+sets mode:\s+(.+)$", re.IGNORECASE)
_TOPIC_CHANGE_RE = re.compile(r"^\*\s+([^\s]+)\s+changes topic to\s+'(.*)'$", re.IGNORECASE)
_TOPIC_IS_RE = re.compile(r"^\*\s+Topic is\s+'(.*)'$", re.IGNORECASE)
_NOW_TALKING_RE = re.compile(r"^\*\s+Now talking in\s+(\S+)", re.IGNORECASE)
_DISCONNECTED_RE = re.compile(r"^\*\s+Disconnected$", re.IGNORECASE)
_SESSION_MSG_RE = re.compile(r"^Session Start|^Session Close|^Session Time|^Session Ident")

_MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _strip_mirc_control_codes(text: str) -> str:
    """Removes IRC color/bold/underline control bytes for normalized field extraction."""
    # \x03NN,MM color codes, \x02 bold, \x1f underline, \x0f reset, \x16 reverse
    cleaned = re.sub(r"\x03(?:\d{1,2}(?:,\d{1,2})?)?", "", text)
    cleaned = re.sub(r"[\x02\x0f\x16\x1f]", "", cleaned)
    return cleaned


def _infer_channel_and_network_from_filename(file_name: str) -> Tuple[Optional[str], Optional[str]]:
    """Extracts channel/ident and IRC network from standard mIRC log naming (#chan.Network.log)."""
    stem = os.path.splitext(os.path.basename(file_name or ""))[0]
    if "." not in stem:
        return (stem or None), None
    ident, network = stem.rsplit(".", 1)
    return (ident or None), (network or None)


def _parse_session_dt(raw_val: str) -> Tuple[Optional[datetime], bool]:
    m = _SESSION_DATETIME_RE.match(raw_val.strip())
    if not m:
        return None, True
    mon_str, day_s, h_s, mi_s, s_s, yr_s = m.groups()
    month = _MONTH_MAP.get(mon_str)
    if not month:
        return None, True
    try:
        # Naive local datetime — timezone is NOT recorded by mIRC!
        return datetime(int(yr_s), month, int(day_s), int(h_s), int(mi_s), int(s_s)), True
    except ValueError:
        return None, True


class MircLogParser(BaseWindowsParser):
    """Structured parser for mIRC communication logs preserving unknown timezone uncertainty."""

    parser_name = "MircLogParser"
    artifact_type = "MIRC_LOG"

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
        """Decodes mIRC log bytes safely (cp1252/latin-1 fallback) and extracts structured records."""
        warnings: List[str] = []
        if not raw_bytes:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"sessions": 0, "messages": 0, "events": 0, "total_records": 0},
                "warnings": ["Zero-byte mIRC log contains no session records."],
            }

        try:
            text = raw_bytes.decode("utf-8")
            encoding_used = "utf-8"
        except UnicodeDecodeError:
            text = raw_bytes.decode("cp1252", errors="replace")
            encoding_used = "cp1252"
            warnings.append("Decoded using cp1252 fallback (legacy Windows encoding).")

        return cls.parse_text(
            text,
            case_id=case_id,
            evidence_id=evidence_id,
            file_name=file_name,
            source_path=source_path,
            evidence_sha256=evidence_sha256,
            is_duplicate_source=is_duplicate_source,
            is_independent_corroboration_source=is_independent_corroboration_source,
            extra_warnings=warnings,
            encoding_used=encoding_used,
        )

    @classmethod
    def parse_text(
        cls,
        text: str,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "",
        source_path: str = "",
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
        extra_warnings: Optional[List[str]] = None,
        encoding_used: str = "utf-8",
    ) -> Dict[str, Any]:
        records: List[Dict[str, Any]] = []
        warnings: List[str] = list(extra_warnings or [])

        file_ident, network_name = _infer_channel_and_network_from_filename(file_name or source_path)
        current_ident: Optional[str] = file_ident
        current_session_dt: Optional[datetime] = None
        last_line_time_secs: Optional[int] = None
        sessions_count = 0
        messages_count = 0
        events_count = 0
        channels_seen: set[str] = set()
        nicks_seen: set[str] = set()

        if file_ident and file_ident.startswith("#"):
            channels_seen.add(file_ident)

        lines = text.splitlines()
        record_idx = 0

        for line_no, raw_line in enumerate(lines, start=1):
            stripped_raw = raw_line.strip()
            if not stripped_raw:
                continue

            clean_line = _strip_mirc_control_codes(stripped_raw).strip()
            line_warnings: List[str] = []

            # 1. Session header lines
            m_start = _SESSION_START_RE.match(clean_line)
            if m_start:
                ts_raw = m_start.group(1).strip()
                dt_naive, _ = _parse_session_dt(ts_raw)
                current_session_dt = dt_naive
                last_line_time_secs = (dt_naive.hour * 3600 + dt_naive.minute * 60 + dt_naive.second) if dt_naive else None
                sessions_count += 1
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=record_idx,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="MIRC_SESSION_START",
                        raw_value=raw_line,
                        source_reference=f"Line {line_no}",
                        parsed_fields={
                            "channel_or_ident": current_ident,
                            "network": network_name,
                            "session_start_local": dt_naive.strftime("%Y-%m-%dT%H:%M:%S") if dt_naive else None,
                            "encoding": encoding_used,
                        },
                        # Preserve UNKNOWN timezone — do NOT append 'Z' / fabricate UTC!
                        timestamp=None,
                        timestamp_raw=ts_raw,
                        timestamp_timezone="UNKNOWN_LOCAL",
                        timestamp_precision="SECOND" if dt_naive else "UNKNOWN",
                        timestamp_source="MIRC_SESSION_HEADER",
                        is_timestamp_ambiguous=True,
                        timestamp_uncertainty_note=(
                            "mIRC logs record local system clock without timezone offset; "
                            "timestamp intentionally NOT converted to UTC."
                        ),
                        warnings=line_warnings,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
                record_idx += 1
                continue

            m_ident = _SESSION_IDENT_RE.match(clean_line)
            if m_ident:
                current_ident = m_ident.group(1).strip()
                if current_ident.startswith("#"):
                    channels_seen.add(current_ident)
                else:
                    nicks_seen.add(current_ident)
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=record_idx,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="MIRC_SESSION_IDENT",
                        raw_value=raw_line,
                        source_reference=f"Line {line_no}",
                        parsed_fields={
                            "session_ident": current_ident,
                            "network": network_name,
                            "is_channel": current_ident.startswith("#"),
                        },
                        timestamp=None,
                        timestamp_raw=None,
                        timestamp_timezone="NONE",
                        timestamp_precision="NONE",
                        timestamp_source="MIRC_SESSION_HEADER",
                        is_timestamp_ambiguous=False,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
                record_idx += 1
                continue

            m_time = _SESSION_TIME_RE.match(clean_line)
            if m_time:
                ts_raw = m_time.group(1).strip()
                dt_naive, _ = _parse_session_dt(ts_raw)
                if dt_naive:
                    current_session_dt = dt_naive
                    last_line_time_secs = dt_naive.hour * 3600 + dt_naive.minute * 60 + dt_naive.second
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=record_idx,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="MIRC_SESSION_TIME",
                        raw_value=raw_line,
                        source_reference=f"Line {line_no}",
                        parsed_fields={
                            "channel_or_ident": current_ident,
                            "network": network_name,
                            "session_time_local": dt_naive.strftime("%Y-%m-%dT%H:%M:%S") if dt_naive else None,
                        },
                        timestamp=None,
                        timestamp_raw=ts_raw,
                        timestamp_timezone="UNKNOWN_LOCAL",
                        timestamp_precision="SECOND" if dt_naive else "UNKNOWN",
                        timestamp_source="MIRC_SESSION_HEADER",
                        is_timestamp_ambiguous=True,
                        timestamp_uncertainty_note="mIRC session time omits timezone offset; NOT converted to UTC.",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
                record_idx += 1
                continue

            m_close = _SESSION_CLOSE_RE.match(clean_line)
            if m_close:
                ts_raw = m_close.group(1).strip()
                dt_naive, _ = _parse_session_dt(ts_raw)
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=record_idx,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="MIRC_SESSION_CLOSE",
                        raw_value=raw_line,
                        source_reference=f"Line {line_no}",
                        parsed_fields={
                            "channel_or_ident": current_ident,
                            "network": network_name,
                            "session_close_local": dt_naive.strftime("%Y-%m-%dT%H:%M:%S") if dt_naive else None,
                        },
                        timestamp=None,
                        timestamp_raw=ts_raw,
                        timestamp_timezone="UNKNOWN_LOCAL",
                        timestamp_precision="SECOND" if dt_naive else "UNKNOWN",
                        timestamp_source="MIRC_SESSION_HEADER",
                        is_timestamp_ambiguous=True,
                        timestamp_uncertainty_note="mIRC session close time omits timezone offset; NOT converted to UTC.",
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
                record_idx += 1
                continue

            # 2. Extract optional leading [HH:MM(:SS)] timestamp
            ts_raw_line: Optional[str] = None
            local_iso: Optional[str] = None
            precision = "NONE"
            ts_source = "NONE"
            ts_tz = "NONE"
            ts_ambig = False
            ts_note: Optional[str] = None
            body = clean_line

            m_ts = _LINE_TS_RE.match(clean_line)
            if m_ts:
                ts_raw_line = m_ts.group(1)
                body = m_ts.group(2).strip()
                tparts = [int(p) for p in ts_raw_line.split(":")]
                hh, mm = tparts[0], tparts[1]
                ss = tparts[2] if len(tparts) == 3 else 0
                precision = "SECOND" if len(tparts) == 3 else "MINUTE"
                ts_source = "MIRC_LINE_TIMESTAMP"
                ts_tz = "UNKNOWN_LOCAL"
                ts_ambig = True
                if current_session_dt is not None:
                    cur_secs = hh * 3600 + mm * 60 + ss
                    # Detect midnight rollover across consecutive line timestamps
                    if last_line_time_secs is not None and cur_secs + 60 < last_line_time_secs:
                        current_session_dt = current_session_dt + timedelta(days=1)
                        line_warnings.append("Midnight rollover inferred from decreasing line clock time.")
                    last_line_time_secs = cur_secs
                    local_dt = current_session_dt.replace(hour=hh, minute=mm, second=ss)
                    local_iso = local_dt.strftime("%Y-%m-%dT%H:%M:%S")
                    ts_note = (
                        "Local date anchored from preceding mIRC session header; "
                        "original timezone is unknown so value is NOT converted to UTC."
                    )
                else:
                    ts_note = "Line contains only clock time without session date anchor or timezone."

            # 3. Classify IRC body event
            record_type = "MIRC_UNPARSED_LINE"
            fields: Dict[str, Any] = {
                "channel_or_ident": current_ident,
                "network": network_name,
                "local_timestamp_inferred": local_iso,
            }

            if m := _CHAT_MSG_RE.match(body):
                raw_nick, msg_text = m.group(1), m.group(2)
                nick = raw_nick.lstrip("@+%&~!")
                nicks_seen.add(nick)
                record_type = "MIRC_CHAT_MESSAGE"
                fields.update({
                    "nickname": nick,
                    "nickname_prefix": raw_nick[: len(raw_nick) - len(nick)] or None,
                    "message": msg_text,
                })
                messages_count += 1
            elif m := _JOIN_RE.match(body):
                nick, hostmask, chan = m.group(1), m.group(2), m.group(3)
                nicks_seen.add(nick)
                channels_seen.add(chan)
                record_type = "MIRC_JOIN"
                fields.update({"nickname": nick, "hostmask": hostmask, "channel": chan})
                events_count += 1
            elif m := _PART_RE.match(body):
                nick, hostmask, chan, reason = m.group(1), m.group(2), m.group(3), m.group(4)
                nicks_seen.add(nick)
                channels_seen.add(chan)
                record_type = "MIRC_PART"
                fields.update({"nickname": nick, "hostmask": hostmask, "channel": chan, "reason": reason})
                events_count += 1
            elif m := _QUIT_RE.match(body):
                nick, hostmask, reason = m.group(1), m.group(2), m.group(3)
                nicks_seen.add(nick)
                record_type = "MIRC_QUIT"
                fields.update({"nickname": nick, "hostmask": hostmask, "reason": reason})
                events_count += 1
            elif m := _NICK_RE.match(body):
                old_nick, new_nick = m.group(1), m.group(2)
                nicks_seen.update((old_nick, new_nick))
                record_type = "MIRC_NICK_CHANGE"
                fields.update({"old_nickname": old_nick, "new_nickname": new_nick})
                events_count += 1
            elif m := _KICK_RE.match(body):
                target, actor, reason = m.group(1), m.group(2), m.group(3)
                nicks_seen.update((target, actor))
                record_type = "MIRC_KICK"
                fields.update({"target_nickname": target, "kicked_by": actor, "reason": reason})
                events_count += 1
            elif m := _MODE_RE.match(body):
                actor, mode_str = m.group(1), m.group(2)
                nicks_seen.add(actor)
                record_type = "MIRC_MODE_CHANGE"
                fields.update({"actor": actor, "mode_change": mode_str})
                events_count += 1
            elif m := _TOPIC_CHANGE_RE.match(body):
                actor, topic = m.group(1), m.group(2)
                nicks_seen.add(actor)
                record_type = "MIRC_TOPIC_CHANGE"
                fields.update({"actor": actor, "topic": topic})
                events_count += 1
            elif m := _TOPIC_IS_RE.match(body):
                record_type = "MIRC_TOPIC_INFO"
                fields.update({"topic": m.group(1)})
                events_count += 1
            elif m := _NOW_TALKING_RE.match(body):
                chan = m.group(1)
                channels_seen.add(chan)
                current_ident = chan
                record_type = "MIRC_CHANNEL_ENTER"
                fields.update({"channel": chan})
                events_count += 1
            elif _DISCONNECTED_RE.match(body):
                record_type = "MIRC_DISCONNECTED"
                events_count += 1
            elif m := _NOTICE_RE.match(body):
                nick, chan, msg_text = m.group(1), m.group(2), m.group(3)
                nicks_seen.add(nick)
                record_type = "MIRC_NOTICE"
                fields.update({"nickname": nick, "target": chan or current_ident, "message": msg_text})
                messages_count += 1
            elif _SESSION_MSG_RE.match(body):
                m_sub = _SESSION_START_RE.match(body)
                if m_sub:
                    dt_naive, _ = _parse_session_dt(m_sub.group(1).strip())
                    if dt_naive:
                        current_session_dt = dt_naive
                        last_line_time_secs = dt_naive.hour * 3600 + dt_naive.minute * 60 + dt_naive.second
                    sessions_count += 1
                    record_type = "MIRC_SESSION_START"
                    fields["session_start_local"] = dt_naive.strftime("%Y-%m-%dT%H:%M:%S") if dt_naive else None
                else:
                    record_type = "MIRC_SESSION_CONTROL"
                    fields["text"] = body
                    events_count += 1
            elif m := _ACTION_RE.match(body):
                actor, action_text = m.group(1), m.group(2)
                # Ignore mIRC system banner lines starting with "* Set by ..." etc.
                if actor.lower() in ("set", "retrieval", "topic", "you", "disconnected", "local", "remote"):
                    record_type = "MIRC_SYSTEM_LINE"
                    fields["text"] = body
                    events_count += 1
                else:
                    nicks_seen.add(actor)
                    record_type = "MIRC_ACTION"
                    fields.update({"nickname": actor, "action": action_text})
                    messages_count += 1
            else:
                fields["text"] = body
                line_warnings.append("Unrecognized mIRC log line format; preserved verbatim.")

            records.append(
                cls.build_record(
                    case_id=case_id,
                    evidence_id=evidence_id,
                    record_index=record_idx,
                    source_path=source_path,
                    evidence_sha256=evidence_sha256,
                    record_type=record_type,
                    raw_value=raw_line,
                    source_reference=f"Line {line_no}",
                    parsed_fields=fields,
                    timestamp=None,
                    timestamp_raw=ts_raw_line,
                    timestamp_timezone=ts_tz,
                    timestamp_precision=precision,
                    timestamp_source=ts_source,
                    is_timestamp_ambiguous=ts_ambig,
                    timestamp_uncertainty_note=ts_note,
                    warnings=line_warnings,
                    is_duplicate_source=is_duplicate_source,
                    is_independent_corroboration_source=is_independent_corroboration_source,
                )
            )
            record_idx += 1

        return {
            "status": "PARSED" if records else "EMPTY",
            "artifact_type": cls.artifact_type,
            "records": records,
            "summary": {
                "network": network_name,
                "channels": sorted(channels_seen),
                "nicknames": sorted(nicks_seen),
                "sessions": sessions_count,
                "messages": messages_count,
                "events": events_count,
                "total_records": len(records),
                "timezone_status": "UNKNOWN_LOCAL (not converted to UTC)",
                "encoding_used": encoding_used,
            },
            "warnings": warnings,
        }
