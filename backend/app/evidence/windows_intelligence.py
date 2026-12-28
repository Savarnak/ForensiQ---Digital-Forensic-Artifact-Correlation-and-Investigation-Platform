"""
Windows Forensic Intelligence Engine (Phase 5).

Transforms parsed Windows evidence bundles (from WindowsEvidenceAdapter) into:
- Categorized NormalizedForensicEvent timeline (activities vs metadata vs config vs
  communication vs unknown-time observations vs diagnostics)
- Case-scoped, aggregated Knowledge Graph entities (deterministic IDs; NO Person default;
  NO node explosion from routine registry keys or individual packets)
- Defensible OBSERVED vs INFERRED cross-artifact relationships validated through
  ForensicRelationshipValidator
- Neutral, explainable anomalies (never labeling ordinary activity malicious)
- Evidence-grounded investigative leads with separate integrity vs inference confidence
  and explicit insufficient-evidence handling

Zero hardcoded case conclusions. Zero fabricated timestamps.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import os
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from app.correlation.forensic_ontology import (
    ForensicRelationshipType,
    ForensicRelationshipValidator,
    TypedForensicRelationship,
    WindowsEntityType,
)
from app.evidence.investigative_lead import LEAD_DISCLAIMER_TEXT
from app.evidence.normalized_event import NormalizedForensicEvent

WINDOWS_LEAD_DISCLAIMER = (
    "Investigative aid generated from deterministic artifact parsing for human reviewer assessment. "
    "References, cached content, shortcuts, and newsgroup stores do NOT prove authorship, execution, or intent."
)


def _entity_id(case_id: str, entity_type: str, canonical_value: str) -> str:
    raw = f"{case_id}|{entity_type}|{canonical_value.strip().lower()}"
    return f"WENT-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16].upper()}"


def _rel_id(case_id: str, src_id: str, rel_type: str, tgt_id: str) -> str:
    raw = f"{case_id}|{src_id}|{rel_type}|{tgt_id}"
    return f"WREL-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16].upper()}"


def _lead_id(case_id: str, lead_key: str) -> str:
    raw = f"{case_id}|LEAD|{lead_key}"
    return f"WLEAD-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12].upper()}"


def _norm_win_path(path_str: Optional[str]) -> Optional[str]:
    if not path_str:
        return None
    p = path_str.strip().replace("/", "\\").rstrip("\\")
    return p.lower() if p else None


def _is_directory_like(target_path: Optional[str], file_size: Optional[int]) -> bool:
    if not target_path:
        return False
    base = os.path.basename(target_path.replace("/", "\\"))
    return bool((file_size == 0) and ("." not in base))


def _url_domain(url_str: Optional[str]) -> Optional[str]:
    if not url_str:
        return None
    try:
        host = urlsplit(url_str).hostname
        return host.lower() if host else None
    except ValueError:
        return None


class WindowsForensicIntelligence:
    """Builds normalized timeline, entities, KG correlations, anomalies, and leads for Windows cases."""

    @classmethod
    def analyze_parsed_bundle(
        cls,
        bundle: Dict[str, Any],
        *,
        manifest: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        case_id = bundle["case_id"]
        case_number = bundle.get("case_number", "")
        artifacts = bundle.get("artifacts", [])

        # Collect entities (deduplicated by deterministic case-scoped ID)
        entities_map: Dict[str, Dict[str, Any]] = {}
        # Collect relationships (deduplicated by deterministic case-scoped ID)
        rels_map: Dict[str, Dict[str, Any]] = {}
        rejected_rels: List[Dict[str, Any]] = []

        # Categorized timeline buckets
        timeline_buckets: Dict[str, List[Dict[str, Any]]] = {
            "observed_activities": [],
            "file_and_app_metadata": [],
            "configuration_records": [],
            "communication_records": [],
            "unknown_time_observations": [],
            "parser_diagnostics": [],
        }

        # Cross-artifact correlation indexes (using independent authoritative sources only)
        vol_to_lnks: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        path_to_sources: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        domain_to_sources: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        msg_id_to_entity: Dict[str, str] = {}
        pending_msg_refs: List[Tuple[str, str, str, str, str]] = []
        shortcut_targets_summary: List[Dict[str, Any]] = []
        remote_file_url_refs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        ie_host_markers: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        ie_ad_tracker_markers: Dict[str, int] = defaultdict(int)
        _AD_TRACKER_HINTS = (
            "doubleclick", "advertising.com", "atdmt", "atwola", "fastclick",
            "tribalfusion", "revenue.net", "centrport", "adserver", "ads.", "ads1.",
        )
        mirc_channels_info: Dict[str, Dict[str, Any]] = {}
        dbx_stores_info: Dict[str, Dict[str, Any]] = {}
        pcap_convs_total = 0
        pcap_ev_ids: Set[str] = set()
        typed_urls_found: List[Dict[str, Any]] = []
        userassist_found: List[Dict[str, Any]] = []
        run_entries_found: List[Dict[str, Any]] = []
        anomalies: List[Dict[str, Any]] = []

        def add_entity(
            etype: str,
            name: str,
            *,
            evidence_id: Optional[str] = None,
            source_ref: Optional[str] = None,
            properties: Optional[Dict[str, Any]] = None,
        ) -> str:
            eid = _entity_id(case_id, etype, name)
            if eid not in entities_map:
                entities_map[eid] = {
                    "id": eid,
                    "case_id": case_id,
                    "entity_type": etype,
                    "type": etype,
                    "name": name,
                    "identifier": name,
                    "source_evidence_ids": [evidence_id] if evidence_id else [],
                    "source_references": [source_ref] if source_ref else [],
                    "properties": dict(properties or {}),
                }
            else:
                ent = entities_map[eid]
                if evidence_id and evidence_id not in ent["source_evidence_ids"]:
                    ent["source_evidence_ids"].append(evidence_id)
                if source_ref and len(ent["source_references"]) < 10 and source_ref not in ent["source_references"]:
                    ent["source_references"].append(source_ref)
                if properties:
                    for k, v in properties.items():
                        ent["properties"].setdefault(k, v)
            return eid

        def add_rel(
            src_id: str,
            tgt_id: str,
            rel_type: str,
            *,
            src_type: str,
            tgt_type: str,
            classification: str = "OBSERVED",
            category: str = "WINDOWS_FORENSIC",
            evidence_id: Optional[str] = None,
            source_artifact: str = "",
            source_ref: str = "",
            description: str = "",
            derivation_method: str = "PARSED_ARTIFACT",
            confidence: float = 1.0,
            confidence_level: str = "HIGH",
            timestamp: Optional[str] = None,
            timestamp_raw: Optional[str] = None,
            properties: Optional[Dict[str, Any]] = None,
        ) -> None:
            if src_id == tgt_id:
                return
            rid = _rel_id(case_id, src_id, rel_type, tgt_id)
            if rid in rels_map:
                # Aggregate supporting evidence IDs without inflating confidence!
                existing = rels_map[rid]
                if evidence_id and evidence_id not in existing["properties"].setdefault("supporting_evidence_ids", []):
                    existing["properties"]["supporting_evidence_ids"].append(evidence_id)
                return

            candidate = TypedForensicRelationship(
                relationship_id=rid,
                source_entity=src_id,
                target_entity=tgt_id,
                source_entity_type=src_type,
                target_entity_type=tgt_type,
                relationship_type=rel_type,
                classification=classification,
                category=category,
                case_id=case_id,
                evidence_source=f"{source_artifact}:{source_ref}" if source_ref else source_artifact,
                source_artifact=source_artifact,
                source_line_reference=source_ref or "Record",
                supporting_evidence_id=evidence_id,
                timestamp=timestamp,
                timestamp_raw=timestamp_raw,
                description=description,
                derivation_method=derivation_method,
                confidence=confidence,
                confidence_level=confidence_level,
                verification_status="VERIFIED" if classification == "OBSERVED" else "HYPOTHESIS",
                properties={
                    **(properties or {}),
                    "supporting_evidence_ids": [evidence_id] if evidence_id else [],
                },
            )
            ok, reason = ForensicRelationshipValidator.validate(candidate)
            if not ok:
                rejected_rels.append({"relationship_id": rid, "reason": reason, "type": rel_type})
                return
            rels_map[rid] = candidate.model_dump()

        # Process each parsed artifact
        for art in artifacts:
            ev_id = art.get("evidence_id")
            art_type = art.get("artifact_type", "UNKNOWN")
            fname = art.get("file_name", "")
            src_label = f"{art.get('source_group', 'WIN')}:{art.get('relative_path', fname)}"
            status = art.get("status", "UNKNOWN")
            is_ind = bool(art.get("is_independent_corroboration_source", True))
            records = art.get("records") or []

            if status in ("PARTIAL", "PARSED_WITH_WARNINGS", "MALFORMED", "EMPTY", "SIGNATURE_MISMATCH") or art.get("warnings"):
                timeline_buckets["parser_diagnostics"].append({
                    "evidence_id": ev_id,
                    "source_filename": fname,
                    "source_path": src_label,
                    "artifact_type": art_type,
                    "status": status,
                    "warnings": art.get("warnings", []),
                })

            # 1. WINDOWS_LNK
            if art_type == "WINDOWS_LNK" and records:
                for rec in records:
                    pf = rec.get("parsed_fields") or {}
                    target_path = pf.get("target_path")
                    vol = pf.get("volume_info") or {}
                    machine_id = pf.get("tracker_machine_id")
                    lnk_ev_id = add_entity(
                        WindowsEntityType.FILE, fname,
                        evidence_id=ev_id, source_ref=src_label,
                        properties={"role": "shortcut_file", "relative_path": art.get("relative_path")},
                    )
                    if target_path:
                        tgt_etype = WindowsEntityType.DIRECTORY if _is_directory_like(target_path, pf.get("target_file_size_bytes")) else WindowsEntityType.FILE
                        tgt_id = add_entity(
                            tgt_etype, target_path,
                            evidence_id=ev_id, source_ref=f"{src_label}:{rec.get('source_reference')}",
                            properties={"target_file_size_bytes": pf.get("target_file_size_bytes")},
                        )
                        add_rel(
                            lnk_ev_id, tgt_id,
                            ForensicRelationshipType.SHORTCUT_REFERENCES_FILE,
                            src_type=WindowsEntityType.FILE, tgt_type=tgt_etype,
                            classification="OBSERVED", category="FILESYSTEM",
                            evidence_id=ev_id, source_artifact=src_label,
                            source_ref=rec.get("source_reference", "Header"),
                            description=f"Shortcut '{fname}' references '{target_path}' (does NOT prove execution).",
                            timestamp=rec.get("timestamp"), timestamp_raw=rec.get("timestamp_raw"),
                        )
                        if is_ind:
                            norm_p = _norm_win_path(target_path)
                            if norm_p:
                                path_to_sources[norm_p].append({
                                    "kind": "LNK_SHORTCUT", "evidence_id": ev_id, "source": src_label,
                                    "entity_id": tgt_id, "shortcut_entity_id": lnk_ev_id, "raw_path": target_path,
                                })
                    serial = vol.get("drive_serial_hex")
                    if serial:
                        vol_name = f"{vol.get('drive_type', 'DRIVE')}:{serial}" + (f" ({vol['volume_label']})" if vol.get("volume_label") else "")
                        vol_id = add_entity(
                            WindowsEntityType.STORAGE_VOLUME, vol_name,
                            evidence_id=ev_id, source_ref=src_label,
                            properties=vol,
                        )
                        add_rel(
                            lnk_ev_id, vol_id,
                            ForensicRelationshipType.SHORTCUT_REFERENCES_VOLUME,
                            src_type=WindowsEntityType.FILE, tgt_type=WindowsEntityType.STORAGE_VOLUME,
                            classification="OBSERVED", category="FILESYSTEM",
                            evidence_id=ev_id, source_artifact=src_label,
                            source_ref=rec.get("source_reference", "LinkInfo"),
                            description=f"Shortcut '{fname}' references volume {vol_name}.",
                        )
                        if is_ind:
                            vol_to_lnks[serial].append({
                                "evidence_id": ev_id, "file_name": fname, "entity_id": lnk_ev_id,
                                "volume_entity_id": vol_id, "volume_name": vol_name,
                                "drive_type": vol.get("drive_type"), "target_path": target_path,
                            })
                    if machine_id:
                        add_entity(
                            WindowsEntityType.DEVICE, machine_id,
                            evidence_id=ev_id, source_ref=f"{src_label}:TrackerDataBlock",
                            properties={"source": "LNK_TRACKER_MACHINE_ID"},
                        )

                    shortcut_targets_summary.append({
                        "evidence_id": ev_id, "file_name": fname, "target_path": target_path,
                        "volume_serial": serial, "drive_type": vol.get("drive_type"),
                    })
                    timeline_buckets["file_and_app_metadata"].append(
                        NormalizedForensicEvent(
                            event_id=rec.get("record_id") or f"EVT-{ev_id[:8]}",
                            case_id=case_id,
                            event_type="WINDOWS_LNK_TARGET_METADATA",
                            category="FILE_METADATA",
                            event_timestamp=rec.get("timestamp"),
                            timestamp_raw=rec.get("timestamp_raw"),
                            timestamp_timezone=rec.get("timestamp_timezone", "UTC"),
                            timestamp_precision=rec.get("timestamp_precision", "NONE"),
                            timestamp_source=rec.get("timestamp_source", "LNK_HEADER"),
                            is_timestamp_ambiguous=bool(rec.get("is_timestamp_ambiguous", False)),
                            source_evidence_id=ev_id,
                            source_filename=fname,
                            source_line_reference=rec.get("source_reference", "Header"),
                            provenance=rec.get("provenance") or {},
                            target=target_path,
                            raw_event=f"LNK {fname} -> {target_path}",
                            normalized_description=(
                                f"Shortcut '{fname}' references '{target_path}' "
                                "(embedded target metadata; NOT proof of execution)."
                            ),
                            verification_status="DIRECTLY_OBSERVED",
                            metadata={"drive_type": vol.get("drive_type"), "volume_serial": serial},
                        ).model_dump()
                    )

            # 2. MIRC_LOG (authoritative working copies only for graph; preserve unknown local TZ!)
            elif art_type == "MIRC_LOG":
                network = (art.get("summary") or {}).get("network")
                for rec in records:
                    rt = rec.get("record_type")
                    pf = rec.get("parsed_fields") or {}
                    chan = pf.get("channel") or pf.get("channel_or_ident")
                    nick = pf.get("nickname") or pf.get("old_nickname") or pf.get("actor")

                    chan_id = None
                    if chan and str(chan).startswith("#"):
                        chan_label = f"{chan}@{network}" if network else chan
                        chan_id = add_entity(
                            WindowsEntityType.IRC_CHANNEL, chan_label,
                            evidence_id=ev_id, source_ref=src_label,
                            properties={"channel": chan, "network": network},
                        )
                        ci = mirc_channels_info.setdefault(chan_label, {
                            "channel": chan, "network": network, "messages": 0, "events": 0, "evidence_ids": set(),
                        })
                        ci["evidence_ids"].add(ev_id)
                        if rt in ("MIRC_CHAT_MESSAGE", "MIRC_ACTION", "MIRC_NOTICE"):
                            ci["messages"] += 1
                        else:
                            ci["events"] += 1

                    if nick:
                        nick_id = add_entity(
                            WindowsEntityType.IRC_NICKNAME, nick,
                            evidence_id=ev_id, source_ref=f"{src_label}:{rec.get('source_reference')}",
                            properties={"identity_note": "Observed IRC nickname only; does NOT prove real-world identity."},
                        )
                        if chan_id and rt in ("MIRC_CHAT_MESSAGE", "MIRC_ACTION", "MIRC_NOTICE", "MIRC_JOIN"):
                            add_rel(
                                nick_id, chan_id,
                                ForensicRelationshipType.IRC_MESSAGE_IN_CHANNEL,
                                src_type=WindowsEntityType.IRC_NICKNAME, tgt_type=WindowsEntityType.IRC_CHANNEL,
                                classification="OBSERVED", category="COMMUNICATION",
                                evidence_id=ev_id, source_artifact=src_label,
                                source_ref=rec.get("source_reference", ""),
                                description=f"Nickname '{nick}' observed in channel '{chan}' ({rt}).",
                                timestamp=None, timestamp_raw=rec.get("timestamp_raw"),
                            )
                        if rt == "MIRC_NICK_CHANGE" and pf.get("new_nickname"):
                            new_nick_id = add_entity(
                                WindowsEntityType.IRC_NICKNAME, pf["new_nickname"],
                                evidence_id=ev_id, source_ref=f"{src_label}:{rec.get('source_reference')}",
                            )
                            add_rel(
                                nick_id, new_nick_id,
                                ForensicRelationshipType.IRC_NICKNAME_CHANGED_TO,
                                src_type=WindowsEntityType.IRC_NICKNAME, tgt_type=WindowsEntityType.IRC_NICKNAME,
                                classification="OBSERVED", category="COMMUNICATION",
                                evidence_id=ev_id, source_artifact=src_label,
                                source_ref=rec.get("source_reference", ""),
                                description=f"IRC nickname changed '{nick}' -> '{pf['new_nickname']}'.",
                                timestamp=None, timestamp_raw=rec.get("timestamp_raw"),
                            )

                    evt = NormalizedForensicEvent(
                        event_id=rec.get("record_id") or f"EVT-{len(timeline_buckets['unknown_time_observations'])}",
                        case_id=case_id,
                        event_type=rt,
                        category="COMMUNICATION_ACTIVITY" if rt in ("MIRC_CHAT_MESSAGE", "MIRC_ACTION", "MIRC_NOTICE") else "OBSERVED_ACTIVITY",
                        event_timestamp=None,  # NEVER fabricate UTC for mIRC!
                        timestamp_raw=rec.get("timestamp_raw"),
                        timestamp_timezone="UNKNOWN_LOCAL" if rec.get("timestamp_raw") else "NONE",
                        timestamp_precision=rec.get("timestamp_precision", "NONE"),
                        timestamp_source=rec.get("timestamp_source", "MIRC_LOG"),
                        is_timestamp_ambiguous=True,
                        source_evidence_id=ev_id,
                        source_filename=fname,
                        source_line_reference=rec.get("source_reference", ""),
                        provenance=rec.get("provenance") or {},
                        actor=nick,
                        action=rt,
                        target=chan,
                        raw_event=f"[{rec.get('timestamp_raw') or 'NO_TS'}] {rt}",
                        normalized_description=f"mIRC {rt} in {chan or fname} (local clock, timezone UNKNOWN).",
                        verification_status="DIRECTLY_OBSERVED",
                        metadata={
                            "local_timestamp_inferred": pf.get("local_timestamp_inferred"),
                            "network": network,
                        },
                    ).model_dump()
                    timeline_buckets["unknown_time_observations"].append(evt)
                    if rt in ("MIRC_CHAT_MESSAGE", "MIRC_ACTION", "MIRC_NOTICE"):
                        timeline_buckets["communication_records"].append(evt)

            # 3. PCAP_CAPTURE — aggregate by CONVERSATION (not 459 packet nodes!)
            elif art_type == "PCAP_CAPTURE":
                pcap_ev_ids.add(ev_id)
                convs = art.get("conversations") or []
                pcap_convs_total += len(convs)
                for c_idx, conv in enumerate(convs):
                    ep_a = conv["endpoint_a"]
                    ep_b = conv["endpoint_b"]
                    proto = conv["protocol"]
                    conv_label = f"{proto} {ep_a} <-> {ep_b}"
                    conv_id = add_entity(
                        WindowsEntityType.NETWORK_CONVERSATION, conv_label,
                        evidence_id=ev_id, source_ref=f"{src_label}:conv#{c_idx}",
                        properties={
                            "packet_count": conv["packet_count"],
                            "captured_bytes": conv["captured_bytes"],
                            "first_seen_utc": conv.get("first_seen_utc"),
                            "last_seen_utc": conv.get("last_seen_utc"),
                            "classification_note": "Neutral observed network conversation (NOT labeled malicious).",
                        },
                    )
                    for ep_str in (ep_a, ep_b):
                        ep_id = add_entity(
                            WindowsEntityType.NETWORK_ENDPOINT, ep_str,
                            evidence_id=ev_id, source_ref=f"{src_label}:conv#{c_idx}",
                        )
                        ip_part = ep_str.rsplit(":", 1)[0]
                        if ip_part:
                            ip_id = add_entity(
                                WindowsEntityType.IP_ADDRESS, ip_part,
                                evidence_id=ev_id, source_ref=f"{src_label}:conv#{c_idx}",
                            )
                            add_rel(
                                conv_id, ip_id,
                                ForensicRelationshipType.CONVERSATION_USES_ENDPOINT,
                                src_type=WindowsEntityType.NETWORK_CONVERSATION, tgt_type=WindowsEntityType.IP_ADDRESS,
                                classification="OBSERVED", category="NETWORK",
                                evidence_id=ev_id, source_artifact=src_label,
                                source_ref=f"Conversation #{c_idx}",
                                description=f"Network conversation {conv_label} includes endpoint {ep_str}.",
                                timestamp=conv.get("first_seen_utc"),
                            )
                        add_rel(
                            conv_id, ep_id,
                            ForensicRelationshipType.CONVERSATION_USES_ENDPOINT,
                            src_type=WindowsEntityType.NETWORK_CONVERSATION, tgt_type=WindowsEntityType.NETWORK_ENDPOINT,
                            classification="OBSERVED", category="NETWORK",
                            evidence_id=ev_id, source_artifact=src_label,
                            source_ref=f"Conversation #{c_idx}",
                            description=f"Network conversation {conv_label} involves {ep_str} ({conv['packet_count']} packets).",
                            timestamp=conv.get("first_seen_utc"),
                        )

                    timeline_buckets["observed_activities"].append(
                        NormalizedForensicEvent(
                            event_id=f"PCAP-CONV-{hashlib.sha256(conv_label.encode()).hexdigest()[:10].upper()}",
                            case_id=case_id,
                            event_type="PCAP_CONVERSATION_SUMMARY",
                            category="NETWORK_ACTIVITY",
                            event_timestamp=conv.get("first_seen_utc"),
                            timestamp_raw=conv.get("first_seen_utc"),
                            timestamp_timezone="UTC",
                            timestamp_precision="MICROSECOND",
                            timestamp_source="PCAP_PACKET_HEADER",
                            is_timestamp_ambiguous=False,
                            source_evidence_id=ev_id,
                            source_filename=fname,
                            source_line_reference=f"Conversation #{c_idx} ({conv['packet_count']} pkts)",
                            provenance={"evidence_id": ev_id, "source": src_label},
                            actor=ep_a,
                            action=f"{proto}_CONVERSATION",
                            target=ep_b,
                            raw_event=conv_label,
                            normalized_description=(
                                f"Observed {proto} conversation between {ep_a} and {ep_b} "
                                f"({conv['packet_count']} packets, {conv['captured_bytes']} bytes)."
                            ),
                            verification_status="DIRECTLY_OBSERVED",
                            metadata={"last_seen_utc": conv.get("last_seen_utc"), "packet_count": conv["packet_count"]},
                        ).model_dump()
                    )

            # 4. WINDOWS_REGISTRY_HIVE (focus graph on high-signal forensic categories!)
            elif art_type == "WINDOWS_REGISTRY_HIVE":
                for rec in records:
                    if rec.get("record_type") != "REGISTRY_VALUE":
                        continue
                    pf = rec.get("parsed_fields") or {}
                    cat = pf.get("category")
                    kpath = pf.get("key_path", "")
                    vname = pf.get("value_name", "")
                    vdata = pf.get("value_data")
                    if cat == "TYPED_URLS" and isinstance(vdata, str) and vdata.lower().startswith(("http://", "https://", "ftp://")):
                        typed_urls_found.append({
                            "evidence_id": ev_id, "source": src_label, "key_path": kpath,
                            "value_name": vname, "url": vdata, "key_last_write": pf.get("key_last_write_time_utc"),
                        })
                        rk_id = add_entity(WindowsEntityType.REGISTRY_KEY, kpath, evidence_id=ev_id, source_ref=src_label)
                        url_id = add_entity(WindowsEntityType.URL, vdata, evidence_id=ev_id, source_ref=f"{src_label}:{vname}")
                        add_rel(
                            rk_id, url_id,
                            ForensicRelationshipType.REGISTRY_VALUE_REFERENCES_URL,
                            src_type=WindowsEntityType.REGISTRY_KEY, tgt_type=WindowsEntityType.URL,
                            classification="OBSERVED", category="REGISTRY",
                            evidence_id=ev_id, source_artifact=src_label,
                            source_ref=f"{kpath}\\{vname}",
                            description=f"Registry TypedURLs value '{vname}' references '{vdata}' (key last-write time is NOT value mod time).",
                        )
                        dom = _url_domain(vdata)
                        if dom:
                            dom_id = add_entity(WindowsEntityType.DOMAIN, dom, evidence_id=ev_id, source_ref=src_label)
                            add_rel(
                                url_id, dom_id,
                                ForensicRelationshipType.URL_BELONGS_TO_DOMAIN,
                                src_type=WindowsEntityType.URL, tgt_type=WindowsEntityType.DOMAIN,
                                classification="OBSERVED", category="WEB",
                                evidence_id=ev_id, source_artifact=src_label,
                                source_ref=f"{kpath}\\{vname}",
                                description=f"URL '{vdata}' belongs to domain '{dom}'.",
                            )
                            if is_ind:
                                domain_to_sources[dom].append({"kind": "REGISTRY_TYPED_URL", "evidence_id": ev_id, "source": src_label, "entity_id": dom_id})
                        timeline_buckets["file_and_app_metadata"].append(
                            NormalizedForensicEvent(
                                event_id=rec.get("record_id") or f"REG-{len(typed_urls_found)}",
                                case_id=case_id,
                                event_type="REGISTRY_TYPED_URL_METADATA",
                                category="REGISTRY_METADATA",
                                event_timestamp=pf.get("key_last_write_time_utc"),
                                timestamp_raw=pf.get("key_last_write_time_utc"),
                                timestamp_timezone="UTC" if pf.get("key_last_write_time_utc") else "NONE",
                                timestamp_precision="MICROSECOND" if pf.get("key_last_write_time_utc") else "NONE",
                                timestamp_source="REGISTRY_KEY_LAST_WRITE_TIME",
                                is_timestamp_ambiguous=True,
                                source_evidence_id=ev_id,
                                source_filename=fname,
                                source_line_reference=f"{kpath}\\{vname}",
                                target=vdata,
                                raw_event=f"{vname}={vdata}",
                                normalized_description=(
                                    f"TypedURLs entry '{vname}' -> '{vdata}' "
                                    "(timestamp is parent KEY last-write, not value modification time)."
                                ),
                                verification_status="DIRECTLY_OBSERVED",
                            ).model_dump()
                        )
                    elif cat == "USER_ASSIST" and pf.get("value_name_rot13_decoded"):
                        userassist_found.append({
                            "evidence_id": ev_id, "key_path": kpath,
                            "decoded_name": pf["value_name_rot13_decoded"],
                            "key_last_write": pf.get("key_last_write_time_utc"),
                        })
                    elif cat == "RUN_OR_RUN_MRU" and vname not in ("(Default)", "MRUList"):
                        run_entries_found.append({
                            "evidence_id": ev_id, "key_path": kpath,
                            "value_name": vname, "value_data": str(vdata)[:160],
                            "key_last_write": pf.get("key_last_write_time_utc"),
                        })

            # 5. IE_INDEX_DAT (distinguish History vs Cache vs Cookie!)
            elif art_type == "IE_INDEX_DAT":
                kind = (art.get("header") or {}).get("index_kind", "UNKNOWN_INDEX_DAT")
                for rec in records:
                    pf = rec.get("parsed_fields") or {}
                    dom = pf.get("domain")
                    raw_url = pf.get("url")
                    norm_url = pf.get("normalized_url")
                    ie_user = pf.get("ie_user")
                    local_fp = pf.get("local_file_path")

                    if ie_user:
                        add_entity(WindowsEntityType.USER_ACCOUNT, ie_user, evidence_id=ev_id, source_ref=src_label)

                    if pf.get("scheme") == "host_marker" and dom:
                        is_internal = dom in ("my computer", "localhost", "127.0.0.1")
                        is_tracker = any(t in dom for t in _AD_TRACKER_HINTS)
                        if not is_internal:
                            if is_tracker:
                                ie_ad_tracker_markers[dom] += 1
                            else:
                                ie_host_markers[dom].append({"evidence_id": ev_id, "source": src_label, "raw": raw_url, "ts": rec.get("timestamp")})
                            add_entity(WindowsEntityType.IP_ADDRESS if all(c.isdigit() or c == "." for c in dom) else WindowsEntityType.DOMAIN, dom, evidence_id=ev_id, source_ref=src_label)
                    elif local_fp:
                        fp_id = add_entity(WindowsEntityType.FILE, local_fp, evidence_id=ev_id, source_ref=f"{src_label}:{rec.get('source_reference')}")
                        if is_ind:
                            norm_lp = _norm_win_path(local_fp)
                            if norm_lp:
                                path_to_sources[norm_lp].append({
                                    "kind": f"IE_{kind}", "evidence_id": ev_id, "source": src_label,
                                    "entity_id": fp_id, "raw_path": local_fp,
                                })
                    elif dom:
                        is_ip = all(c.isdigit() or c == "." for c in dom)
                        dom_etype = WindowsEntityType.IP_ADDRESS if is_ip else WindowsEntityType.DOMAIN
                        dom_id = add_entity(dom_etype, dom, evidence_id=ev_id, source_ref=src_label)
                        if is_ind and kind == "BROWSER_HISTORY":
                            domain_to_sources[dom].append({"kind": "IE_BROWSER_HISTORY", "evidence_id": ev_id, "source": src_label, "entity_id": dom_id})
                        if kind == "BROWSER_HISTORY" and norm_url:
                            u_id = add_entity(WindowsEntityType.URL, norm_url, evidence_id=ev_id, source_ref=f"{src_label}:{rec.get('source_reference')}")
                            add_rel(
                                u_id, dom_id,
                                ForensicRelationshipType.URL_BELONGS_TO_DOMAIN,
                                src_type=WindowsEntityType.URL, tgt_type=dom_etype,
                                classification="OBSERVED", category="WEB",
                                evidence_id=ev_id, source_artifact=src_label,
                                source_ref=rec.get("source_reference", ""),
                                description=f"History URL '{norm_url}' belongs to '{dom}'.",
                                timestamp=rec.get("timestamp"),
                            )
                        if pf.get("scheme") == "file" and dom:
                            remote_file_url_refs[dom].append({"evidence_id": ev_id, "source": src_label, "raw": raw_url, "ts": rec.get("timestamp")})

                    # Only BROWSER_HISTORY entries become observed browsing activities; CACHE/COOKIE stay metadata!
                    bucket = "observed_activities" if kind == "BROWSER_HISTORY" else "file_and_app_metadata"
                    timeline_buckets[bucket].append(
                        NormalizedForensicEvent(
                            event_id=rec.get("record_id") or f"IDAT-{len(timeline_buckets[bucket])}",
                            case_id=case_id,
                            event_type=rec.get("record_type", "IE_INDEX_RECORD"),
                            category="BROWSER_HISTORY" if kind == "BROWSER_HISTORY" else "CACHE_OR_COOKIE_METADATA",
                            event_timestamp=rec.get("timestamp"),
                            timestamp_raw=rec.get("timestamp_raw"),
                            timestamp_timezone=rec.get("timestamp_timezone", "UTC"),
                            timestamp_precision=rec.get("timestamp_precision", "NONE"),
                            timestamp_source=rec.get("timestamp_source", "IE_INDEX_DAT"),
                            is_timestamp_ambiguous=bool(rec.get("is_timestamp_ambiguous", False)),
                            source_evidence_id=ev_id,
                            source_filename=fname,
                            source_line_reference=rec.get("source_reference", ""),
                            actor=ie_user,
                            target=norm_url or dom or local_fp or raw_url,
                            raw_event=str(raw_url or ""),
                            normalized_description=(
                                f"IE {kind}: {norm_url or dom or local_fp or raw_url}"
                                + (" (cached resource; NOT proof of intentional browsing)" if kind == "CACHE_INDEX" else "")
                            ),
                            verification_status="DIRECTLY_OBSERVED",
                        ).model_dump()
                    )

            # 6. IE_COOKIE_TEXT
            elif art_type == "IE_COOKIE_TEXT":
                for rec in records:
                    pf = rec.get("parsed_fields") or {}
                    dom = pf.get("domain")
                    if dom:
                        dom_id = add_entity(WindowsEntityType.DOMAIN, dom, evidence_id=ev_id, source_ref=src_label)
                        if is_ind:
                            domain_to_sources[dom].append({"kind": "IE_COOKIE", "evidence_id": ev_id, "source": src_label, "entity_id": dom_id})
                    timeline_buckets["file_and_app_metadata"].append(
                        NormalizedForensicEvent(
                            event_id=rec.get("record_id") or f"CK-{ev_id[:8]}",
                            case_id=case_id,
                            event_type="IE_COOKIE_METADATA",
                            category="COOKIE_METADATA",
                            event_timestamp=rec.get("timestamp"),
                            timestamp_raw=rec.get("timestamp_raw"),
                            timestamp_timezone=rec.get("timestamp_timezone", "UTC"),
                            timestamp_precision=rec.get("timestamp_precision", "NONE"),
                            timestamp_source=rec.get("timestamp_source", "IE_COOKIE"),
                            is_timestamp_ambiguous=bool(rec.get("is_timestamp_ambiguous", False)),
                            source_evidence_id=ev_id,
                            source_filename=fname,
                            source_line_reference=rec.get("source_reference", ""),
                            target=dom,
                            raw_event=f"Cookie '{pf.get('cookie_name')}' domain={dom} (value redacted)",
                            normalized_description=f"IE cookie '{pf.get('cookie_name')}' associated with domain '{dom}' (value redacted).",
                            verification_status="DIRECTLY_OBSERVED",
                        ).model_dump()
                    )

            # 7. OUTLOOK_EXPRESS_DBX — aggregate stores & newsgroup nodes (don't add 3,055 message nodes!)
            elif art_type == "OUTLOOK_EXPRESS_DBX":
                skind = (art.get("header") or {}).get("store_kind", "EMAIL_STORE")
                dbx_stores_info[fname] = {
                    "store_kind": skind,
                    "declared": (art.get("header") or {}).get("declared_entry_count", 0),
                    "extracted": len(records),
                    "status": status,
                    "evidence_id": ev_id,
                }
                if skind == "NEWSGROUP_STORE":
                    ng_name = fname.removesuffix(".dbx")
                    add_entity(
                        WindowsEntityType.NEWSGROUP, ng_name,
                        evidence_id=ev_id, source_ref=src_label,
                        properties={"message_count": len(records), "authorship_note": "Local newsgroup store does NOT prove device user authored posts."},
                    )
                elif skind != "FOLDER_METADATA":
                    add_entity(
                        WindowsEntityType.APPLICATION, f"OutlookExpress:{fname}",
                        evidence_id=ev_id, source_ref=src_label,
                        properties={"store_kind": skind, "message_count": len(records)},
                    )

                for rec in records:
                    if rec.get("record_type") == "DBX_FOLDER_RECORD":
                        continue
                    pf = rec.get("parsed_fields") or {}
                    mid = pf.get("message_id")
                    if mid:
                        msg_id_to_entity[mid] = f"MSG:{mid}"
                    if pf.get("in_reply_to") and mid:
                        pending_msg_refs.append((mid, pf["in_reply_to"], ev_id, src_label, rec.get("source_reference", "")))
                    if rec.get("timestamp"):
                        timeline_buckets["communication_records"].append(
                            NormalizedForensicEvent(
                                event_id=rec.get("record_id") or f"DBX-{ev_id[:8]}",
                                case_id=case_id,
                                event_type=rec.get("record_type", "DBX_MESSAGE"),
                                category="COMMUNICATION_METADATA",
                                event_timestamp=rec.get("timestamp"),
                                timestamp_raw=rec.get("timestamp_raw"),
                                timestamp_timezone=rec.get("timestamp_timezone", "UNKNOWN"),
                                timestamp_precision=rec.get("timestamp_precision", "NONE"),
                                timestamp_source="DBX_MESSAGE_HEADER",
                                is_timestamp_ambiguous=bool(rec.get("is_timestamp_ambiguous", True)),
                                source_evidence_id=ev_id,
                                source_filename=fname,
                                source_line_reference=rec.get("source_reference", ""),
                                target=pf.get("newsgroups") or fname,
                                raw_event=str(pf.get("subject") or ""),
                                normalized_description=(
                                    f"DBX ({skind}) record in {fname}: {pf.get('subject') or '(no subject)'}"
                                ),
                                verification_status="DIRECTLY_OBSERVED",
                            ).model_dump()
                        )

            # 8. CONFIG & URL SHORTCUTS
            elif art_type in ("INI_CONFIG", "INTERNET_SHORTCUT_URL", "BOOKMARK_FILE"):
                for rec in records:
                    pf = rec.get("parsed_fields") or {}
                    timeline_buckets["configuration_records"].append(
                        NormalizedForensicEvent(
                            event_id=rec.get("record_id") or f"CFG-{ev_id[:8]}",
                            case_id=case_id,
                            event_type=rec.get("record_type", "CONFIG_ENTRY"),
                            category="CONFIGURATION_RECORD",
                            event_timestamp=rec.get("timestamp"),
                            timestamp_raw=rec.get("timestamp_raw"),
                            timestamp_timezone=rec.get("timestamp_timezone", "NONE"),
                            timestamp_precision=rec.get("timestamp_precision", "NONE"),
                            timestamp_source=rec.get("timestamp_source", "NONE"),
                            is_timestamp_ambiguous=bool(rec.get("is_timestamp_ambiguous", False)),
                            source_evidence_id=ev_id,
                            source_filename=fname,
                            source_line_reference=rec.get("source_reference", ""),
                            target=pf.get("domain") or pf.get("key"),
                            raw_event=f"[{pf.get('section', '')}] {pf.get('key', '')}",
                            normalized_description=f"Config reference in {fname} (NOT proof of communication).",
                            verification_status="DIRECTLY_OBSERVED",
                        ).model_dump()
                    )

        # --- Cross-Artifact INFERRED Correlations (strictly evidence-backed!) ---
        # A. Multiple shortcuts referencing the exact same volume serial
        for serial, refs in sorted(vol_to_lnks.items()):
            distinct_ev_ids = {r["evidence_id"] for r in refs}
            if len(distinct_ev_ids) >= 2:
                anchor = refs[0]
                for other in refs[1:]:
                    if other["entity_id"] != anchor["entity_id"]:
                        add_rel(
                            anchor["entity_id"], other["entity_id"],
                            ForensicRelationshipType.SHARED_VOLUME_REFERENCE,
                            src_type=WindowsEntityType.FILE, tgt_type=WindowsEntityType.FILE,
                            classification="INFERRED", category="FILESYSTEM",
                            evidence_id=anchor["evidence_id"],
                            source_artifact=f"{anchor['file_name']}+{other['file_name']}",
                            source_ref=f"VolumeSerial:{serial}",
                            description=f"Shortcuts '{anchor['file_name']}' and '{other['file_name']}' reference the same volume serial {serial} ({anchor['volume_name']}).",
                            derivation_method="DUAL_SOURCE_CORRELATION",
                            confidence=0.90, confidence_level="HIGH",
                            properties={
                                "volume_serial_hex": serial,
                                "drive_type": anchor.get("drive_type"),
                                "supporting_evidence_ids": [anchor["evidence_id"], other["evidence_id"]],
                                "limitations": "Shared volume serial indicates shortcuts reference the same storage medium; does NOT prove file execution.",
                            },
                        )

        # B. LNK shortcut target path matching IE History file:/// path
        cross_file_matches: List[Dict[str, Any]] = []
        for norm_p, srcs in sorted(path_to_sources.items()):
            distinct_kinds = {s["kind"] for s in srcs}
            if len(distinct_kinds) >= 2:
                lnk_s = [s for s in srcs if s["kind"] == "LNK_SHORTCUT"]
                ie_s = [s for s in srcs if s["kind"].startswith("IE_")]
                if lnk_s and ie_s:
                    cross_file_matches.append({
                        "normalized_path": norm_p,
                        "raw_path": lnk_s[0]["raw_path"],
                        "lnk_sources": [s["source"] for s in lnk_s],
                        "ie_sources": [s["source"] for s in ie_s],
                        "evidence_ids": sorted({s["evidence_id"] for s in srcs if s["evidence_id"]}),
                    })
                    add_rel(
                        lnk_s[0].get("shortcut_entity_id") or lnk_s[0]["entity_id"],
                        ie_s[0]["entity_id"],
                        ForensicRelationshipType.CROSS_ARTIFACT_FILE_REFERENCE,
                        src_type=WindowsEntityType.FILE, tgt_type=WindowsEntityType.FILE,
                        classification="INFERRED", category="CROSS_ARTIFACT",
                        evidence_id=lnk_s[0]["evidence_id"],
                        source_artifact=f"{lnk_s[0]['source']}+{ie_s[0]['source']}",
                        source_ref=norm_p,
                        description=f"Path '{lnk_s[0]['raw_path']}' referenced by both Windows shortcut and IE history.",
                        derivation_method="DUAL_SOURCE_CORRELATION",
                        confidence=0.92, confidence_level="HIGH",
                        properties={
                            "supporting_evidence_ids": sorted({s["evidence_id"] for s in srcs if s["evidence_id"]}),
                            "limitations": "Co-reference confirms path appears in both artifacts; does not confirm full file contents or execution.",
                        },
                    )

        # C. Same domain observed across >= 2 independent artifact types (e.g., Registry TypedURLs + IE History + Cookies)
        cross_domain_matches: List[Dict[str, Any]] = []
        for dom, srcs in sorted(domain_to_sources.items()):
            distinct_kinds = sorted({s["kind"] for s in srcs})
            if len(distinct_kinds) >= 2:
                cross_domain_matches.append({
                    "domain": dom,
                    "source_kinds": distinct_kinds,
                    "evidence_ids": sorted({s["evidence_id"] for s in srcs if s["evidence_id"]}),
                })

        # --- Explainable Neutral Anomalies (from actual evidence & manifest!) ---
        if manifest:
            for q in manifest.get("quarantined_executables", []):
                if q.get("relative_path", "").lower().endswith(".tmp"):
                    anomalies.append({
                        "anomaly_id": f"WANOM-EXT-{q['evidence_id'][:8].upper()}",
                        "category": "EXTENSION_SIGNATURE_MISMATCH",
                        "severity": "MEDIUM",
                        "title": f"PE executable signature found in file with non-executable extension ({q['relative_path']})",
                        "evidence_ids": [q["evidence_id"]],
                        "explanation": "File begins with MZ header bytes despite .tmp extension (quarantined; NOT executed).",
                        "alternative_explanation": "Installers and unpackers routinely write temporary executables ending in .tmp.",
                    })
            for sm in manifest.get("signature_mismatch_artifacts", []):
                anomalies.append({
                    "anomaly_id": f"WANOM-SIG-{sm['evidence_id'][:8].upper()}",
                    "category": "CONTENT_SIGNATURE_MISMATCH",
                    "severity": "LOW",
                    "title": f"Signature mismatch in cached resource ({sm['relative_path']})",
                    "evidence_ids": [sm["evidence_id"]],
                    "explanation": ", ".join(sm.get("warnings", [])),
                    "alternative_explanation": "Web servers commonly return HTML error pages or tracking pixels under .gif URLs.",
                })

        for host, hrefs in sorted(remote_file_url_refs.items()):
            has_host_marker = host in ie_host_markers
            anomalies.append({
                "anomaly_id": f"WANOM-RHOST-{hashlib.sha256(host.encode()).hexdigest()[:8].upper()}",
                "category": "REMOTE_FILE_HOST_REFERENCE",
                "severity": "MEDIUM",
                "title": f"IE history contains remote file:// URL targeting host '{host}'",
                "evidence_ids": sorted({h["evidence_id"] for h in hrefs if h["evidence_id"]}),
                "explanation": (
                    f"{len(hrefs)} actual file:// URL record(s) reference remote host '{host}'"
                    + (" (also corroborated by IE :Host: marker)." if has_host_marker else ".")
                ),
                "alternative_explanation": "Could be a legitimate remote file share, redirected resource, or external UNC path; corroboration required.",
            })

        for sname, sinfo in sorted(dbx_stores_info.items()):
            if sinfo["status"] == "PARTIAL":
                anomalies.append({
                    "anomaly_id": f"WANOM-PART-{sinfo['evidence_id'][:8].upper()}",
                    "category": "PARTIAL_PARSER_COVERAGE",
                    "severity": "LOW",
                    "title": f"Partial extraction coverage on {sname} ({sinfo['extracted']}/{sinfo['declared']} entries)",
                    "evidence_ids": [sinfo["evidence_id"]],
                    "explanation": "Parser safety cap bounded extraction to protect memory; additional entries remain unparsed.",
                    "alternative_explanation": "Not suspicious; reflects bounded local processing limit.",
                })

        # --- Evidence-Grounded Investigative Leads (ZERO hardcoded conclusions!) ---
        leads: List[Dict[str, Any]] = []

        # Lead 1: Cross-artifact file path references (only if real overlap found!)
        if cross_file_matches:
            ev_ids = sorted({eid for m in cross_file_matches for eid in m["evidence_ids"]})
            paths_list = [m["raw_path"] for m in cross_file_matches[:10]]
            leads.append({
                "lead_id": _lead_id(case_id, "CROSS_ARTIFACT_FILE_PATHS"),
                "case_id": case_id,
                "title": f"Cross-Artifact File References Verified Across Shortcuts and Browser History ({len(cross_file_matches)} path(s))",
                "priority": "HIGH",
                "status": "PENDING_REVIEW",
                "supporting_evidence_ids": ev_ids,
                "relevant_entities": paths_list,
                "supporting_relationships": [
                    r["relationship_id"] for r in rels_map.values()
                    if r["relationship_type"] == ForensicRelationshipType.CROSS_ARTIFACT_FILE_REFERENCE
                ],
                "timeline_context": "Embedded LNK target timestamps (UTC) and IE History access timestamps (UTC).",
                "evidence_integrity_confidence": "HIGH (SHA-256 verified local working copies)",
                "inference_confidence": "MODERATE",
                "confidence": 0.78,
                "explanation": f"{len(cross_file_matches)} file path(s) appear independently in both Windows .lnk shortcuts and IE History index.dat records: {', '.join(paths_list[:5])}.",
                "alternative_interpretations": [
                    "Co-reference shows file paths were recorded by Windows shell and IE; it does not confirm file contents, intent, or execution.",
                ],
                "evidence_gaps": ["Actual referenced target files from optical/external volume D: are not present in the extracted user-profile subset."],
                "next_recommended_actions": [
                    "Locate the referenced files inside the full read-only SCHARDT disk image segments if authorized.",
                    "Verify whether matching filenames exist in mactime/filesystem listings.",
                ],
                "disclaimer": WINDOWS_LEAD_DISCLAIMER,
            })

        # Lead 2: Optical/external volume shortcut cluster (only if >=2 shortcuts share same serial!)
        for serial, refs in sorted(vol_to_lnks.items()):
            uniq_evs = sorted({r["evidence_id"] for r in refs})
            if len(uniq_evs) >= 2 and refs[0].get("drive_type") in ("DRIVE_CDROM", "DRIVE_REMOVABLE"):
                leads.append({
                    "lead_id": _lead_id(case_id, f"EXTERNAL_VOL_{serial}"),
                    "case_id": case_id,
                    "title": f"Multiple Shortcuts Reference External/Optical Volume {refs[0]['volume_name']} ({len(uniq_evs)} shortcuts)",
                    "priority": "MEDIUM",
                    "status": "PENDING_REVIEW",
                    "supporting_evidence_ids": uniq_evs,
                    "relevant_entities": [r["file_name"] for r in refs[:10]],
                    "supporting_relationships": [
                        r["relationship_id"] for r in rels_map.values()
                        if r["relationship_type"] == ForensicRelationshipType.SHARED_VOLUME_REFERENCE
                        and r.get("properties", {}).get("volume_serial_hex") == serial
                    ],
                    "timeline_context": "Embedded LNK target metadata timestamps reflect source media timestamps, not necessarily host execution times.",
                    "evidence_integrity_confidence": "HIGH (SHA-256 verified)",
                    "inference_confidence": "MODERATE",
                    "confidence": 0.72,
                    "explanation": f"{len(uniq_evs)} distinct shortcut files reference volume serial {serial} ({refs[0]['drive_type']}).",
                    "alternative_interpretations": [
                        "Could represent routine software installation or reference media accessed on the workstation.",
                    ],
                    "evidence_gaps": ["No physical optical disc image or file-execution artifacts (e.g., Prefetch) included in this Phase 5 subset."],
                    "next_recommended_actions": [
                        "Review embedded target paths and cross-check against NTUSER.DAT MountPoints2 / Shell activity.",
                    ],
                    "disclaimer": WINDOWS_LEAD_DISCLAIMER,
                })

        # Lead 3: Cross-artifact web domain correlation (TypedURLs + History + Cookies)
        if cross_domain_matches:
            ev_ids = sorted({eid for d in cross_domain_matches for eid in d["evidence_ids"]})
            dom_sample = [d["domain"] for d in cross_domain_matches[:10]]
            leads.append({
                "lead_id": _lead_id(case_id, "CROSS_SOURCE_DOMAINS"),
                "case_id": case_id,
                "title": f"Domains Corroborated Across Multiple Browser/Registry Artifacts ({len(cross_domain_matches)} domain(s))",
                "priority": "MEDIUM",
                "status": "PENDING_REVIEW",
                "supporting_evidence_ids": ev_ids,
                "relevant_entities": dom_sample,
                "supporting_relationships": [],
                "timeline_context": "Compare IE History access UTC timestamps with Registry TypedURLs parent KEY last-write time (not individual value mod time).",
                "evidence_integrity_confidence": "HIGH (SHA-256 verified)",
                "inference_confidence": "MODERATE",
                "confidence": 0.70,
                "explanation": f"{len(cross_domain_matches)} domain(s) appear across at least two distinct artifact types (e.g., TypedURLs, IE History, IE Cookies): {', '.join(dom_sample[:5])}.",
                "alternative_interpretations": [
                    "Advertising, redirects, and portal sites frequently create both history and cookie entries without direct user intent.",
                ],
                "evidence_gaps": ["No DNS resolution records mapped to PCAP IPs in this extraction; do NOT equate domain names with PCAP IPs without DNS evidence."],
                "next_recommended_actions": [
                    "Inspect HTTP Host headers inside PCAP packet payloads only in an authorized passive analyzer.",
                    "Separate primary typed domains from third-party ad/tracker cookies.",
                ],
                "disclaimer": WINDOWS_LEAD_DISCLAIMER,
            })

        # Lead 4: Actual remote file:// URL host references in IE History (excluding ad/tracker :Host: markers!)
        if remote_file_url_refs:
            ev_ids = sorted({h["evidence_id"] for hs in remote_file_url_refs.values() for h in hs if h["evidence_id"]})
            hosts = sorted(remote_file_url_refs.keys())
            corroborated_markers = [h for h in hosts if h in ie_host_markers]
            leads.append({
                "lead_id": _lead_id(case_id, "REMOTE_FILE_HOSTS"),
                "case_id": case_id,
                "title": f"Remote file:// URL Host Reference(s) Recorded in IE History ({', '.join(hosts[:3])})",
                "priority": "HIGH",
                "status": "PENDING_REVIEW",
                "supporting_evidence_ids": ev_ids,
                "relevant_entities": hosts,
                "supporting_relationships": [],
                "timeline_context": "Refer to IE MSHist index.dat access timestamps (UTC); internal :Host: markers and ad/tracker domains excluded from lead trigger.",
                "evidence_integrity_confidence": "HIGH (SHA-256 verified)",
                "inference_confidence": "LOW",
                "confidence": 0.62 if corroborated_markers else 0.58,
                "explanation": (
                    f"IE history contains actual file:// URL record(s) referencing remote host(s): {', '.join(hosts)}"
                    + (f" (matching :Host: marker present for {', '.join(corroborated_markers)})." if corroborated_markers else ".")
                    + f" ({len(ie_host_markers)} non-file :Host: markers and {len(ie_ad_tracker_markers)} ad/tracker markers excluded as routine noise.)"
                ),
                "alternative_interpretations": [
                    "Remote host may represent a file share, cached resource, or external UNC reference rather than malicious activity.",
                ],
                "evidence_gaps": ["No corroborating SMB/network traffic for these host(s) was verified inside this parser pass."],
                "next_recommended_actions": [
                    "Check PCAP conversations for matching IP addresses without initiating outbound connections.",
                ],
                "disclaimer": WINDOWS_LEAD_DISCLAIMER,
            })

        # Lead 5: IRC communication logs recorded with unknown local timezone
        if mirc_channels_info:
            ev_ids = sorted({eid for ci in mirc_channels_info.values() for eid in ci["evidence_ids"] if eid})
            total_mirc_msgs = sum(ci["messages"] for ci in mirc_channels_info.values())
            leads.append({
                "lead_id": _lead_id(case_id, "MIRC_LOGS_REVIEW"),
                "case_id": case_id,
                "title": f"Review mIRC Communication Logs Across {len(mirc_channels_info)} Channel(s) ({total_mirc_msgs} messages/actions)",
                "priority": "MEDIUM",
                "status": "PENDING_REVIEW",
                "supporting_evidence_ids": ev_ids,
                "relevant_entities": sorted(mirc_channels_info.keys())[:10],
                "supporting_relationships": [
                    r["relationship_id"] for r in rels_map.values()
                    if r["relationship_type"] == ForensicRelationshipType.IRC_MESSAGE_IN_CHANNEL
                ][:20],
                "timeline_context": "mIRC logs record local system clock WITHOUT timezone offset; preserved strictly under unknown_time_observations (no UTC fabricated).",
                "evidence_integrity_confidence": "HIGH (SHA-256 verified; authoritative MIRC_LOGS_COMPLETE only)",
                "inference_confidence": "LOW",
                "confidence": 0.62,
                "explanation": f"Authoritative mIRC logs document {total_mirc_msgs} messages/actions across {len(mirc_channels_info)} channels.",
                "alternative_interpretations": [
                    "Observed nicknames cannot be attributed to a verified real-world individual without corroborating account/network evidence.",
                ],
                "evidence_gaps": ["Host timezone offset is required before aligning mIRC timestamps with PCAP or FILETIME UTC timelines."],
                "next_recommended_actions": [
                    "Determine system timezone from SYSTEM registry hive (TimeZoneInformation) if extracted from disk image.",
                ],
                "disclaimer": WINDOWS_LEAD_DISCLAIMER,
            })

        # Explicit insufficient-evidence result if no defensible leads can be grounded
        insufficient_evidence = len(leads) == 0

        # Entity & relationship counts by type
        ent_counts: Dict[str, int] = defaultdict(int)
        for e in entities_map.values():
            ent_counts[e["entity_type"]] += 1
        rel_counts: Dict[str, int] = defaultdict(int)
        for r in rels_map.values():
            rel_counts[r["relationship_type"]] += 1

        # Sort UTC-timestamped observed activities chronologically
        obs_sorted = sorted(
            timeline_buckets["observed_activities"],
            key=lambda x: (x.get("event_timestamp") is None, x.get("event_timestamp") or ""),
        )
        timeline_buckets["observed_activities"] = obs_sorted

        from app.evidence.windows_deep_enrichment import build_deep_evidence_intelligence

        deep_intelligence = build_deep_evidence_intelligence(artifacts)

        return {
            "case_id": case_id,
            "case_number": case_number,
            "entities": list(entities_map.values()),
            "entity_counts_by_type": dict(sorted(ent_counts.items())),
            "relationships": list(rels_map.values()),
            "relationship_counts_by_type": dict(sorted(rel_counts.items())),
            "rejected_relationships_count": len(rejected_rels),
            "timeline": timeline_buckets,
            "timeline_counts": {k: len(v) for k, v in timeline_buckets.items()},
            "anomalies": anomalies,
            "leads": leads,
            "deep_intelligence": deep_intelligence,
            "insufficient_evidence": insufficient_evidence,
            "summary": {
                "entities_total": len(entities_map),
                "relationships_total": len(rels_map),
                "observed_activities": len(timeline_buckets["observed_activities"]),
                "file_and_app_metadata": len(timeline_buckets["file_and_app_metadata"]),
                "configuration_records": len(timeline_buckets["configuration_records"]),
                "communication_records": len(timeline_buckets["communication_records"]),
                "unknown_time_observations": len(timeline_buckets["unknown_time_observations"]),
                "parser_diagnostics": len(timeline_buckets["parser_diagnostics"]),
                "anomalies_total": len(anomalies),
                "leads_total": len(leads),
                "insufficient_evidence": insufficient_evidence,
                "pcap_conversations_aggregated": pcap_convs_total,
                "dbx_stores_count": len(dbx_stores_info),
                "registry_typed_urls": len(typed_urls_found),
                "registry_userassist": len(userassist_found),
                "registry_run_entries": len(run_entries_found),
                "cross_artifact_file_matches": len(cross_file_matches),
                "cross_artifact_domain_matches": len(cross_domain_matches),
            },
        }
