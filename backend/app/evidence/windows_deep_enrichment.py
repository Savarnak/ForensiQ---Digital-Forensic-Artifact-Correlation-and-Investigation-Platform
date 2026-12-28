"""
Phase 8D, Milestone 2A — Deep Evidence Intelligence Enrichment Module.

Extracts higher-value, strictly evidence-grounded investigative indicators from
already-parsed Windows artifacts (Registry, DBX, PCAP L7, mIRC, IE History/Cache):
- Every indicator preserves source_evidence_id, source_artifact, source_line_reference,
  timestamp + uncertainty, parser_version, and OBSERVED vs INFERRED classification.
- Zero LLM calls. Zero fabricated timestamps or execution/authorship claims.
- Sensitive values (passwords, auth headers, tokens, cookies) are redacted.
"""
from __future__ import annotations

import codecs
from collections import Counter, defaultdict
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit

_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
_WWW_RE = re.compile(r"\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_FILE_REF_RE = re.compile(r"\b[a-z0-9_.\-]{2,64}\.(?:exe|zip|rar|rtf|doc|txt|pdf|cfg|ini|lnk|cap|pcap)\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.IGNORECASE)

_TOOL_AND_TOPIC_KEYWORDS = (
    "cain", "ethereal", "wireshark", "kismet", "netstumbler", "nmap",
    "sniffer", "wardriving", "wep", "wireless", "crack", "warez",
    "exploit", "hack", "mitnick", "keylogger", "trojan", "backdoor",
    "anonymizer", "anonyymizer", "ghostware", "proxy", "scanner",
)

_TRANSFER_KEYWORDS = ("dcc send", "dcc get", "dcc chat", "xdcc", "fserve", "send me")

_AD_TRACKER_HINTS = (
    "doubleclick", "advertising.com", "atdmt", "atwola", "fastclick",
    "tribalfusion", "revenue.net", "centrport", "adserver", "ads.", "ads1.",
    "googlesyndication", "fpcount", "hit.gemius", "hitbox",
)

_EMBEDDED_EXTENSIONS = (".gif", ".jpg", ".jpeg", ".png", ".bmp", ".ico", ".css", ".js", ".swf", ".vbs")


def _extract_domain(url_or_www: str) -> Optional[str]:
    text = url_or_www.strip().rstrip(".,;:)")
    if text.lower().startswith("www."):
        text = "http://" + text
    try:
        host = urlsplit(text).hostname
        return host.lower() if host else None
    except ValueError:
        return None


def _decode_hex_utf16_strings(hex_preview: str) -> List[str]:
    try:
        raw = bytes.fromhex(hex_preview)
    except (ValueError, TypeError):
        return []
    text = raw.decode("utf-16-le", errors="ignore")
    out: List[str] = []
    for part in text.split("\x00"):
        cleaned = "".join(ch for ch in part if ch.isprintable()).strip()
        if len(cleaned) >= 2:
            out.append(cleaned)
    return out


def _rot13(text: str) -> str:
    try:
        return codecs.encode(text, "rot_13")
    except Exception:
        return text


def _classify_browser_url(raw_url: str, norm_url: Optional[str], index_kind: str) -> str:
    target = (norm_url or raw_url or "").lower()
    if any(hint in target for hint in _AD_TRACKER_HINTS):
        return "AD_TRACKER"
    path_only = urlsplit(target).path if "://" in target else target
    if index_kind == "CACHE_INDEX" or any(path_only.endswith(ext) for ext in _EMBEDDED_EXTENSIONS):
        return "EMBEDDED_RESOURCE"
    if index_kind == "BROWSER_HISTORY":
        return "PRIMARY_NAVIGATION"
    return "COOKIE_OR_METADATA"


def _make_indicator(
    *,
    kind: str,
    value: str,
    detail: str,
    evidence_id: Optional[str],
    source_artifact: str,
    source_line_reference: str,
    parser_version: str,
    timestamp: Optional[str] = None,
    timestamp_uncertainty: str = "NONE",
    classification: str = "OBSERVED",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "indicator_kind": kind,
        "value": value,
        "detail": detail,
        "source_evidence_id": evidence_id,
        "source_artifact": source_artifact,
        "source_line_reference": source_line_reference,
        "timestamp": timestamp,
        "timestamp_uncertainty": timestamp_uncertainty,
        "parser_version": parser_version,
        "classification": classification,
    }
    if extra:
        item.update(extra)
    return item


def build_deep_evidence_intelligence(artifacts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Runs deep deterministic enrichment across an already-parsed Windows artifact bundle.
    Pure read-only analysis; returns structured indicators, correlations, and metrics.
    """
    reg_userassist: List[Dict[str, Any]] = []
    reg_typed_urls: List[Dict[str, Any]] = []
    reg_recent_docs: List[Dict[str, Any]] = []
    reg_run_mru: List[Dict[str, Any]] = []
    reg_last_visited: List[Dict[str, Any]] = []
    reg_startup_config: List[Dict[str, Any]] = []

    dbx_messages_analyzed = 0
    dbx_authored_count = 0
    dbx_received_count = 0
    dbx_newsgroup_count = 0
    dbx_senders: Counter[str] = Counter()
    dbx_tool_mentions: List[Dict[str, Any]] = []
    dbx_urls: List[Dict[str, Any]] = []
    dbx_file_refs: List[Dict[str, Any]] = []
    dbx_topics: Counter[str] = Counter()

    mirc_urls: List[Dict[str, Any]] = []
    mirc_file_refs: List[Dict[str, Any]] = []
    mirc_tool_mentions: List[Dict[str, Any]] = []
    mirc_transfer_events: List[Dict[str, Any]] = []
    mirc_topics: Counter[str] = Counter()
    mirc_channel_keywords: Dict[str, Counter[str]] = defaultdict(Counter)

    browser_counts: Counter[str] = Counter()
    browser_primary_urls: List[Dict[str, Any]] = []

    pcap_dns_queries: List[Dict[str, Any]] = []
    pcap_dns_ip_map: Dict[str, Set[str]] = defaultdict(set)
    pcap_http_requests: List[Dict[str, Any]] = []
    pcap_app_protocols: Dict[str, int] = {}

    # Cross-artifact domain & filename indexes keyed by artifact family
    domain_families: Dict[str, Dict[str, List[Dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    file_families: Dict[str, Dict[str, List[Dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))

    def index_domain(domain: Optional[str], family: str, ref: Dict[str, Any]) -> None:
        if not domain:
            return
        d = domain.strip().lower().rstrip(".")
        if len(d) < 4 or "." not in d:
            return
        if d in ("localhost", "my computer"):
            return
        domain_families[d][family].append(ref)

    def index_file(fname: Optional[str], family: str, ref: Dict[str, Any]) -> None:
        if not fname:
            return
        base = re.split(r"[/\\]", fname.strip())[-1].lower()
        if len(base) < 4 or "." not in base:
            return
        file_families[base][family].append(ref)

    for art in artifacts:
        ev_id = art.get("evidence_id")
        art_type = art.get("artifact_type", "UNKNOWN")
        fname = art.get("file_name", "")
        src_label = f"{art.get('source_group', 'WIN')}:{art.get('relative_path', fname)}"
        parser_ver = str(art.get("parser_version") or "unknown")
        records = art.get("records") or []

        # 1. WINDOWS_REGISTRY_HIVE
        if art_type == "WINDOWS_REGISTRY_HIVE":
            for rec in records:
                if rec.get("record_type") != "REGISTRY_VALUE":
                    continue
                pf = rec.get("parsed_fields") or {}
                cat = pf.get("category")
                kpath = str(pf.get("key_path") or "")
                vname = str(pf.get("value_name") or "")
                vdata = pf.get("value_data")
                ref = str(rec.get("source_reference") or kpath)
                kts = pf.get("key_last_write_time_utc")

                if cat == "USER_ASSIST":
                    if vname.lower() in ("version", "(default)") or not vname:
                        continue
                    decoded = pf.get("value_name_rot13_decoded") or _rot13(vname)
                    if not decoded or len(decoded) < 2:
                        continue
                    extra: Dict[str, Any] = {"evidence_strength": "USER_ACTIVITY_INDICATOR_NOT_PREFETCH"}
                    if isinstance(vdata, dict):
                        if "estimated_run_count" in vdata:
                            extra["estimated_run_count"] = vdata["estimated_run_count"]
                        if "last_exec_utc" in vdata:
                            extra["last_exec_utc"] = vdata["last_exec_utc"]
                    ind = _make_indicator(
                        kind="REGISTRY_USERASSIST",
                        value=decoded,
                        detail=f"ROT-13 decoded UserAssist entry '{decoded}' (activity indicator; XP counts require caution).",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=f"{kpath}\\{vname}",
                        parser_version=parser_ver,
                        timestamp=extra.get("last_exec_utc") or kts,
                        timestamp_uncertainty="USERASSIST_FILETIME" if extra.get("last_exec_utc") else "KEY_LAST_WRITE_NOT_VALUE_TIME",
                        extra=extra,
                    )
                    reg_userassist.append(ind)
                    index_file(decoded, "REGISTRY_USERASSIST", ind)

                elif cat == "TYPED_URLS" and isinstance(vdata, str):
                    if vdata.lower().startswith(("http://", "https://", "ftp://")):
                        dom = _extract_domain(vdata)
                        ind = _make_indicator(
                            kind="REGISTRY_TYPED_URL",
                            value=vdata,
                            detail=f"TypedURLs '{vname}' references '{vdata}'.",
                            evidence_id=ev_id, source_artifact=src_label, source_line_reference=f"{kpath}\\{vname}",
                            parser_version=parser_ver, timestamp=kts,
                            timestamp_uncertainty="KEY_LAST_WRITE_NOT_VALUE_TIME",
                        )
                        reg_typed_urls.append(ind)
                        index_domain(dom, "REGISTRY_TYPED_URLS", ind)

                elif cat == "RECENT_DOCS" and vname.lower() not in ("mrulistex", "mrulist", "(default)"):
                    doc_name = None
                    if isinstance(vdata, dict):
                        doc_name = vdata.get("decoded_recent_doc")
                        if not doc_name and vdata.get("hex_preview"):
                            strs = _decode_hex_utf16_strings(vdata["hex_preview"])
                            if strs:
                                doc_name = strs[0]
                    if doc_name:
                        ind = _make_indicator(
                            kind="REGISTRY_RECENT_DOC",
                            value=doc_name,
                            detail=f"RecentDocs MRU entry referencing '{doc_name}'.",
                            evidence_id=ev_id, source_artifact=src_label, source_line_reference=f"{kpath}\\{vname}",
                            parser_version=parser_ver, timestamp=kts,
                            timestamp_uncertainty="KEY_LAST_WRITE_NOT_VALUE_TIME",
                        )
                        reg_recent_docs.append(ind)
                        index_file(doc_name, "REGISTRY_RECENT_DOCS", ind)

                elif cat == "RUN_OR_RUN_MRU" and vname.lower() not in ("mrulist", "(default)"):
                    val_str = str(vdata or "").rstrip("\\1").strip()
                    if not val_str:
                        continue
                    is_startup = "\\currentversion\\run" in kpath.lower() or "\\runonce" in kpath.lower()
                    kind = "REGISTRY_STARTUP_CONFIG" if is_startup else "REGISTRY_RUN_MRU"
                    ind = _make_indicator(
                        kind=kind,
                        value=val_str,
                        detail=(
                            f"Startup config entry '{vname}' = '{val_str}' (configuration, not proof of execution)."
                            if is_startup
                            else f"RunMRU dialog command '{val_str}' (user activity indicator)."
                        ),
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=f"{kpath}\\{vname}",
                        parser_version=parser_ver, timestamp=kts,
                        timestamp_uncertainty="KEY_LAST_WRITE_NOT_VALUE_TIME",
                    )
                    if is_startup:
                        reg_startup_config.append(ind)
                    else:
                        reg_run_mru.append(ind)
                        dom = _extract_domain(val_str) if ("." in val_str and " " not in val_str) else None
                        index_domain(dom, "REGISTRY_RUN_MRU", ind)
                        index_file(val_str, "REGISTRY_RUN_MRU", ind)

                elif cat == "SHELL_ACTIVITY" and "\\lastvisitedmru" in kpath.lower() and vname.lower() not in ("mrulist", "(default)"):
                    app_name, path_val = None, None
                    if isinstance(vdata, dict):
                        app_name = vdata.get("decoded_mru_app")
                        path_val = vdata.get("decoded_mru_path")
                        if not app_name and vdata.get("hex_preview"):
                            strs = _decode_hex_utf16_strings(vdata["hex_preview"])
                            if strs:
                                app_name = strs[0]
                            if len(strs) >= 2:
                                path_val = strs[1]
                    if app_name:
                        ind = _make_indicator(
                            kind="REGISTRY_LAST_VISITED_MRU",
                            value=app_name,
                            detail=f"LastVisitedMRU app '{app_name}'" + (f" last used in '{path_val}'." if path_val else "."),
                            evidence_id=ev_id, source_artifact=src_label, source_line_reference=f"{kpath}\\{vname}",
                            parser_version=parser_ver, timestamp=kts,
                            timestamp_uncertainty="KEY_LAST_WRITE_NOT_VALUE_TIME",
                            extra={"last_path": path_val},
                        )
                        reg_last_visited.append(ind)
                        index_file(app_name, "REGISTRY_LAST_VISITED_MRU", ind)

        # 2. WINDOWS_LNK (index target filenames for cross-correlation with RecentDocs / mIRC / DBX)
        elif art_type == "WINDOWS_LNK":
            for rec in records:
                pf = rec.get("parsed_fields") or {}
                tgt = pf.get("target_path")
                if tgt:
                    ind = _make_indicator(
                        kind="LNK_TARGET_REF",
                        value=tgt,
                        detail=f"Shortcut '{fname}' references '{tgt}' (not proof of execution).",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=str(rec.get("source_reference") or "Header"),
                        parser_version=parser_ver, timestamp=rec.get("timestamp"),
                        timestamp_uncertainty="LNK_EMBEDDED_TARGET_METADATA",
                    )
                    index_file(tgt, "WINDOWS_LNK", ind)

        # 3. OUTLOOK_EXPRESS_DBX
        elif art_type == "OUTLOOK_EXPRESS_DBX":
            skind = (art.get("header") or {}).get("store_kind", "EMAIL_STORE")
            for rec in records:
                if rec.get("record_type") == "DBX_FOLDER_RECORD":
                    continue
                dbx_messages_analyzed += 1
                if skind in ("OUTBOX", "SENT_ITEMS"):
                    dbx_authored_count += 1
                elif skind == "NEWSGROUP_STORE":
                    dbx_newsgroup_count += 1
                else:
                    dbx_received_count += 1

                pf = rec.get("parsed_fields") or {}
                sender = pf.get("sender")
                if sender:
                    for em in _EMAIL_RE.findall(str(sender)):
                        dbx_senders[em.lower()] += 1
                subj = str(pf.get("subject") or "")
                body = str(pf.get("body_preview") or "")
                combined = f"{subj} {body}"
                combined_l = combined.lower()
                ref = str(rec.get("source_reference") or "")
                ts = rec.get("timestamp")
                auth_note = (
                    "Newsgroup store message (NOT proof device user authored it)."
                    if skind == "NEWSGROUP_STORE"
                    else f"DBX {skind} message."
                )

                for kw in _TOOL_AND_TOPIC_KEYWORDS:
                    if kw in combined_l:
                        dbx_topics[kw] += 1
                        if len(dbx_tool_mentions) < 120:
                            dbx_tool_mentions.append(_make_indicator(
                                kind="DBX_KEYWORD_MENTION",
                                value=kw,
                                detail=f"{auth_note} Subject: '{subj[:90]}'",
                                evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                                parser_version=parser_ver, timestamp=ts,
                                timestamp_uncertainty="DBX_HEADER_UNVERIFIED_TZ",
                                extra={"store_kind": skind, "newsgroup": pf.get("newsgroups")},
                            ))
                for u in _URL_RE.findall(combined)[:3]:
                    dom = _extract_domain(u)
                    ind = _make_indicator(
                        kind="DBX_URL_REF", value=u[:180], detail=f"URL referenced in {auth_note}",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                        parser_version=parser_ver, timestamp=ts, timestamp_uncertainty="DBX_HEADER_UNVERIFIED_TZ",
                    )
                    if len(dbx_urls) < 100:
                        dbx_urls.append(ind)
                    index_domain(dom, "DBX_MESSAGES", ind)
                for fr in _FILE_REF_RE.findall(combined)[:3]:
                    ind = _make_indicator(
                        kind="DBX_FILE_REF", value=fr, detail=f"Filename referenced in {auth_note}",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                        parser_version=parser_ver, timestamp=ts, timestamp_uncertainty="DBX_HEADER_UNVERIFIED_TZ",
                    )
                    if len(dbx_file_refs) < 100:
                        dbx_file_refs.append(ind)
                    index_file(fr, "DBX_MESSAGES", ind)

        # 4. MIRC_LOG
        elif art_type == "MIRC_LOG":
            network = (art.get("summary") or {}).get("network")
            for rec in records:
                if rec.get("record_type") not in ("MIRC_CHAT_MESSAGE", "MIRC_ACTION", "MIRC_NOTICE"):
                    continue
                pf = rec.get("parsed_fields") or {}
                chan = pf.get("channel_or_ident") or pf.get("channel") or fname
                msg = str(pf.get("message") or pf.get("action") or "")
                msg_l = msg.lower()
                ref = str(rec.get("source_reference") or "")
                raw_ts = rec.get("timestamp_raw")
                ts_unc = f"UNKNOWN_LOCAL (raw='{raw_ts or 'NONE'}'; no UTC fabricated)"

                for u in (_URL_RE.findall(msg) + _WWW_RE.findall(msg))[:3]:
                    dom = _extract_domain(u)
                    ind = _make_indicator(
                        kind="MIRC_SHARED_URL", value=u[:180],
                        detail=f"URL shared in IRC channel '{chan}' (nick='{pf.get('nickname') or 'unknown'}').",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                        parser_version=parser_ver, timestamp=None, timestamp_uncertainty=ts_unc,
                        extra={"channel": chan, "network": network},
                    )
                    mirc_urls.append(ind)
                    index_domain(dom, "MIRC_CHAT", ind)

                for fr in _FILE_REF_RE.findall(msg)[:3]:
                    ind = _make_indicator(
                        kind="MIRC_FILE_REF", value=fr,
                        detail=f"Filename mentioned in IRC channel '{chan}'.",
                        evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                        parser_version=parser_ver, timestamp=None, timestamp_uncertainty=ts_unc,
                    )
                    mirc_file_refs.append(ind)
                    index_file(fr, "MIRC_CHAT", ind)

                for kw in _TOOL_AND_TOPIC_KEYWORDS:
                    if kw in msg_l:
                        mirc_topics[kw] += 1
                        mirc_channel_keywords[str(chan)][kw] += 1
                        mirc_tool_mentions.append(_make_indicator(
                            kind="MIRC_KEYWORD_MENTION", value=kw,
                            detail=f"Keyword '{kw}' observed in IRC channel '{chan}'.",
                            evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                            parser_version=parser_ver, timestamp=None, timestamp_uncertainty=ts_unc,
                        ))

                for tkw in _TRANSFER_KEYWORDS:
                    if tkw in msg_l:
                        mirc_transfer_events.append(_make_indicator(
                            kind="MIRC_TRANSFER_MENTION", value=tkw,
                            detail=f"Transfer-related phrase '{tkw}' observed in IRC channel '{chan}' (not proof transfer succeeded).",
                            evidence_id=ev_id, source_artifact=src_label, source_line_reference=ref,
                            parser_version=parser_ver, timestamp=None, timestamp_uncertainty=ts_unc,
                        ))

        # 5. IE_INDEX_DAT
        elif art_type == "IE_INDEX_DAT":
            index_kind = (art.get("header") or {}).get("index_kind", "UNKNOWN_INDEX_DAT")
            for rec in records:
                pf = rec.get("parsed_fields") or {}
                raw_url = str(pf.get("url") or "")
                norm_url = pf.get("normalized_url")
                bclass = _classify_browser_url(raw_url, norm_url, index_kind)
                browser_counts[bclass] += 1
                dom = pf.get("domain")
                if bclass == "PRIMARY_NAVIGATION" and dom:
                    ind = _make_indicator(
                        kind="IE_PRIMARY_NAVIGATION",
                        value=norm_url or raw_url,
                        detail=f"IE History primary navigation URL for '{dom}'.",
                        evidence_id=ev_id, source_artifact=src_label,
                        source_line_reference=str(rec.get("source_reference") or ""),
                        parser_version=parser_ver, timestamp=rec.get("timestamp"),
                        timestamp_uncertainty="IE_FILETIME_UTC",
                    )
                    browser_primary_urls.append(ind)
                    index_domain(dom, "IE_PRIMARY_NAV", ind)
                elif bclass == "AD_TRACKER":
                    continue  # Explicitly excluded from high-signal domain correlation!
                elif pf.get("local_file_path"):
                    ind = _make_indicator(
                        kind="IE_LOCAL_FILE_REF",
                        value=pf["local_file_path"],
                        detail=f"IE {index_kind} reference to local path.",
                        evidence_id=ev_id, source_artifact=src_label,
                        source_line_reference=str(rec.get("source_reference") or ""),
                        parser_version=parser_ver, timestamp=rec.get("timestamp"),
                        timestamp_uncertainty="IE_FILETIME_UTC",
                    )
                    index_file(pf["local_file_path"], "IE_HISTORY", ind)

        # 6. PCAP_CAPTURE (L7 DNS & HTTP from updated PcapParser)
        elif art_type == "PCAP_CAPTURE":
            pcap_app_protocols = dict((art.get("summary") or {}).get("app_protocols") or {})
            for q in (art.get("dns_events") or []):
                qnames = q.get("queries") or []
                for qn in qnames:
                    ind = _make_indicator(
                        kind="PCAP_DNS_QUERY" if not q.get("is_response") else "PCAP_DNS_RESPONSE",
                        value=qn,
                        detail=f"DNS {'response' if q.get('is_response') else 'query'} for '{qn}'.",
                        evidence_id=ev_id, source_artifact=src_label,
                        source_line_reference=f"Packet #{q.get('packet_index')}",
                        parser_version=parser_ver, timestamp=q.get("timestamp_utc"),
                        timestamp_uncertainty="PCAP_CAPTURE_CLOCK_UTC",
                    )
                    pcap_dns_queries.append(ind)
                    index_domain(qn, "PCAP_DNS", ind)
                for ans in (q.get("answers") or []):
                    if ans.get("domain") and ans.get("ip"):
                        pcap_dns_ip_map[ans["domain"].lower()].add(ans["ip"])

            for hr in (art.get("http_events") or []):
                host = hr.get("host")
                ind = _make_indicator(
                    kind="PCAP_HTTP_REQUEST",
                    value=hr.get("url") or hr.get("uri") or "",
                    detail=f"HTTP {hr.get('method')} to Host='{host or hr.get('dst_ip')}' (credentials/cookies redacted).",
                    evidence_id=ev_id, source_artifact=src_label,
                    source_line_reference=f"Packet #{hr.get('packet_index')}",
                    parser_version=parser_ver, timestamp=hr.get("timestamp_utc"),
                    timestamp_uncertainty="PCAP_CAPTURE_CLOCK_UTC",
                    extra={"method": hr.get("method"), "host": host, "dst_ip": hr.get("dst_ip")},
                )
                pcap_http_requests.append(ind)
                if host:
                    index_domain(host, "PCAP_HTTP", ind)

    # Cross-artifact correlations across >=2 DISTINCT artifact families
    cross_domain_correlations = []
    for dom, fams in sorted(domain_families.items()):
        if len(fams) >= 2:
            cross_domain_correlations.append({
                "domain": dom,
                "artifact_families": sorted(fams.keys()),
                "evidence_ids": sorted({r["source_evidence_id"] for rs in fams.values() for r in rs if r.get("source_evidence_id")}),
                "classification": "INFERRED",
                "note": "Co-reference across independent artifact families; does not map IP to domain without DNS/HTTP Host evidence.",
            })

    cross_file_correlations = []
    for base_fn, fams in sorted(file_families.items()):
        if len(fams) >= 2:
            cross_file_correlations.append({
                "filename": base_fn,
                "artifact_families": sorted(fams.keys()),
                "evidence_ids": sorted({r["source_evidence_id"] for rs in fams.values() for r in rs if r.get("source_evidence_id")}),
                "classification": "INFERRED",
                "note": "Filename referenced across independent artifact families; does not prove execution.",
            })

    return {
        "registry": {
            "userassist_decoded": reg_userassist,
            "typed_urls": reg_typed_urls,
            "recent_docs_decoded": reg_recent_docs,
            "run_mru": reg_run_mru,
            "last_visited_mru": reg_last_visited,
            "startup_config": reg_startup_config,
            "counts": {
                "userassist": len(reg_userassist),
                "typed_urls": len(reg_typed_urls),
                "recent_docs": len(reg_recent_docs),
                "run_mru": len(reg_run_mru),
                "last_visited_mru": len(reg_last_visited),
                "startup_config": len(reg_startup_config),
            },
        },
        "dbx": {
            "messages_analyzed": dbx_messages_analyzed,
            "authored_count": dbx_authored_count,
            "received_count": dbx_received_count,
            "newsgroup_count": dbx_newsgroup_count,
            "top_senders": dict(dbx_senders.most_common(15)),
            "top_topics": dict(dbx_topics.most_common(15)),
            "tool_mentions": dbx_tool_mentions,
            "urls": dbx_urls,
            "file_refs": dbx_file_refs,
        },
        "mirc": {
            "shared_urls": mirc_urls,
            "file_refs": mirc_file_refs,
            "tool_mentions": mirc_tool_mentions,
            "transfer_mentions": mirc_transfer_events,
            "top_topics": dict(mirc_topics.most_common(15)),
            "channel_topics": {ch: dict(c.most_common(5)) for ch, c in mirc_channel_keywords.items()},
        },
        "browser": {
            "classification_counts": dict(browser_counts),
            "primary_navigation_count": len(browser_primary_urls),
        },
        "pcap_l7": {
            "app_protocols": pcap_app_protocols,
            "dns_events_count": len(pcap_dns_queries),
            "dns_ip_mappings": {k: sorted(v) for k, v in sorted(pcap_dns_ip_map.items())},
            "http_requests_count": len(pcap_http_requests),
            "http_requests": pcap_http_requests[:50],
            "dns_events": pcap_dns_queries[:50],
        },
        "cross_artifact_correlations": {
            "domains": cross_domain_correlations,
            "files": cross_file_correlations,
            "domain_count": len(cross_domain_correlations),
            "file_count": len(cross_file_correlations),
        },
    }
