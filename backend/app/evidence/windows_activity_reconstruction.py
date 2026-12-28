"""
Phase 8D, Milestone 3 — Evidence-Backed Activity Reconstruction, Hypothesis & Lead Engine.

Pure deterministic, zero-LLM forensic reasoning module that transforms validated
Windows forensic records (original Case 004 + Milestone 2C.1/2C.2/2C.3 supplemental)
into:
1. Unified Forensic Activities (strict schema with provenance + timestamp uncertainty)
2. Deterministic Activity Chains & Typed Relationships (exact IDs preferred over timing)
3. Investigator-Reviewable Hypotheses (supporting, contradictory, missing, alternatives)
4. Evidence-Backed Investigative Leads (explicit relationship IDs, separated evidence
   strength vs investigative priority, human_review_status='PENDING_REVIEW')
5. Explicit False-Positive Exclusions / Downgrades

Strict rules:
- Zero criminal attribution or malicious-intent claims.
- Temporal proximity is NEVER represented as causation.
- Backup copies / duplicate sources NEVER count as independent corroboration.
- Downloaded newsgroup content is NEVER attributed as user-authored.
- Vendor-bundled server lists are NEVER treated as user connection history.
- Empty SecEvent.Evt is NEVER interpreted as proof that no activity occurred.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

RELATIONSHIP_TYPES = {
    "SAME_MESSAGE_IDENTIFIER",
    "SAME_ACCOUNT_IDENTIFIER",
    "APPLICATION_INSTALLATION_CORROBORATION",
    "APPLICATION_EXECUTION_CORROBORATION",
    "FILE_DELETION_REFERENCE",
    "TEMPORAL_PROXIMITY",
    "POSSIBLE_ACTIVITY_ASSOCIATION",
}


def _det_id(prefix: str, *parts: Any) -> str:
    joined = "|".join(str(p or "") for p in parts)
    return f"{prefix}-{hashlib.sha256(joined.encode('utf-8')).hexdigest()[:14].upper()}"


def _norm_basename(path: Optional[str]) -> str:
    if not path:
        return ""
    return re.split(r"[/\\]", path.strip())[-1].lower()


def _make_activity(
    *,
    case_id: str,
    category: str,
    action: str,
    obj: str,
    target: Optional[str],
    actor_ref: Optional[str],
    ts_original: Optional[str],
    ts_normalized: Optional[str],
    ts_precision: str,
    ts_uncertainty: str,
    evidence_ids: List[str],
    record_ids: List[str],
    source_refs: List[str],
    status: str,  # OBSERVED | INFERRED
    alternatives: List[str],
    limitations: List[str],
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    aid = _det_id("WACT", case_id, category, action, obj, ts_original or ts_normalized or "", ",".join(sorted(record_ids)))
    item: Dict[str, Any] = {
        "activity_id": aid,
        "case_id": case_id,
        "activity_category": category,
        "actor_or_account_ref": actor_ref,
        "application_or_object": obj,
        "action": action,
        "target": target,
        "original_timestamp": ts_original,
        "normalized_timestamp": ts_normalized,
        "timestamp_precision": ts_precision,
        "timestamp_uncertainty": ts_uncertainty,
        "supporting_evidence_ids": sorted(set(e for e in evidence_ids if e)),
        "supporting_record_ids": sorted(set(r for r in record_ids if r)),
        "source_references": sorted(set(s for s in source_refs if s)),
        "relationship_ids": [],
        "observation_status": status,
        "alternative_interpretations": list(alternatives),
        "limitations": list(limitations),
    }
    if extra:
        item.update(extra)
    return item


def build_activity_reconstruction_bundle(
    *,
    case_id: str,
    system_intel: Optional[Dict[str, Any]] = None,
    software_intel: Optional[Dict[str, Any]] = None,
    sam_meta: Optional[Dict[str, Any]] = None,
    prefetch_records: Optional[List[Dict[str, Any]]] = None,
    evt_records: Optional[List[Dict[str, Any]]] = None,
    info2_records: Optional[List[Dict[str, Any]]] = None,
    install_log_records: Optional[List[Dict[str, Any]]] = None,
    agent_records: Optional[List[Dict[str, Any]]] = None,
    app_config_records: Optional[List[Dict[str, Any]]] = None,
    dbx_records: Optional[List[Dict[str, Any]]] = None,
    userassist_entries: Optional[List[Dict[str, Any]]] = None,
    lnk_records: Optional[List[Dict[str, Any]]] = None,
    pcap_summary: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Deterministically constructs unified activities, typed relationships, activity chains,
    investigative hypotheses, evidence-backed leads, and false-positive exclusions.
    """
    activities: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    fp_exclusions: List[Dict[str, Any]] = []
    negative_findings: List[str] = []

    def add_rel(
        rel_type: str,
        src_act: str,
        dst_act: str,
        obs_status: str,
        rationale: str,
        ev_ids: List[str],
        rec_ids: List[str],
        is_independent: bool = True,
    ) -> Dict[str, Any]:
        assert rel_type in RELATIONSHIP_TYPES
        rid = _det_id("WREL", case_id, rel_type, src_act, dst_act)
        rel = {
            "relationship_id": rid,
            "case_id": case_id,
            "relationship_type": rel_type,
            "source_activity_id": src_act,
            "target_activity_id": dst_act,
            "observation_status": obs_status,
            "is_independent_corroboration": is_independent,
            "rationale": rationale,
            "supporting_evidence_ids": sorted(set(e for e in ev_ids if e)),
            "supporting_record_ids": sorted(set(r for r in rec_ids if r)),
        }
        relationships.append(rel)
        for act in activities:
            if act["activity_id"] in (src_act, dst_act):
                if rid not in act["relationship_ids"]:
                    act["relationship_ids"].append(rid)
        return rel

    # ── Track False-Positive Exclusions / Negative Findings ──
    for cfg in app_config_records or []:
        pf = cfg.get("parsed_fields") or {}
        if pf.get("is_user_connection_history") is False:
            fp_exclusions.append({
                "rule": "VENDOR_DEFAULT_SERVER_LIST_EXCLUDED",
                "source": cfg.get("original_source_path"),
                "reason": pf.get("note") or "Vendor-bundled template/server directory is not user connection history.",
            })
    for ar in agent_records or []:
        if ar.get("is_duplicate_source"):
            fp_exclusions.append({
                "rule": "BACKUP_DATABASE_NOT_INDEPENDENT",
                "source": ar.get("original_source_path"),
                "reason": "Backup database file deduplicated; excluded from independent corroboration count.",
            })
        elif (ar.get("parsed_fields") or {}).get("message_origin_class") == "DOWNLOADED_NEWSGROUP_CONTENT":
            fp_exclusions.append({
                "rule": "DOWNLOADED_NEWSGROUP_NOT_USER_AUTHORED",
                "source": ar.get("source_reference"),
                "reason": "Usenet/newsgroup header classified as downloaded content; not attributed to account holder.",
            })
    if evt_records is not None and not any("sec" in (r.get("original_source_path") or "").lower() for r in evt_records):
        negative_findings.append(
            "SecEvent.Evt contains 0 records; do NOT interpret an empty security log as proof that no activity occurred or that auditing was disabled."
        )
    if pcap_summary and pcap_summary.get("dns_events_count", 0) == 0:
        negative_findings.append(
            "PCAP capture contains 0 DNS packets; IP-to-domain attribution outside decoded HTTP Host headers is unsupported."
        )

    # ── 1. Account Activities (SAM safe metadata) ──
    sid_to_act: Dict[str, Dict[str, Any]] = {}
    for acct in (sam_meta or {}).get("accounts") or []:
        sid = acct.get("account_sid")
        act = _make_activity(
            case_id=case_id,
            category="ACCOUNT_OBSERVATION",
            action="LOCAL_ACCOUNT_PRESENT",
            obj=str(acct.get("account_name") or f"RID_{acct.get('rid')}"),
            target=sid,
            actor_ref=sid,
            ts_original=acct.get("key_last_write_utc"),
            ts_normalized=acct.get("key_last_write_utc"),
            ts_precision="MICROSECOND" if acct.get("key_last_write_utc") else "NONE",
            ts_uncertainty="KEY_LAST_WRITE_NOT_LOGON_TIME",
            evidence_ids=[str((sam_meta or {}).get("evidence_id") or "SAM")],
            record_ids=[_det_id("WREC", case_id, "SAM", acct.get("rid"))],
            source_refs=[f"SAM\\Domains\\Account\\Users\\{acct.get('rid', 0):08X}"],
            status="OBSERVED",
            alternatives=["Local account may be created by OS setup, vendor, or another individual."],
            limitations=["Password hashes excluded by allow-list; account holder != physical operator."],
        )
        activities.append(act)
        if sid:
            sid_to_act[sid] = act

    # ── 2. System Startup / Shutdown Events (EVT) ──
    for er in evt_records or []:
        pf = er.get("parsed_fields") or {}
        cat = pf.get("event_category")
        if cat not in ("SYSTEM_STARTUP", "SYSTEM_SHUTDOWN", "INSTALLATION_ACTIVITY", "APPLICATION_OR_SYSTEM_ERROR"):
            continue
        act = _make_activity(
            case_id=case_id,
            category=cat,
            action=f"EVT_{pf.get('event_id')}_{pf.get('event_source')}",
            obj=str(pf.get("event_source") or "UNKNOWN"),
            target=", ".join(pf.get("insertion_strings")[:1]) if pf.get("insertion_strings") else None,
            actor_ref=pf.get("user_sid"),
            ts_original=er.get("timestamp_raw"),
            ts_normalized=er.get("timestamp"),
            ts_precision=er.get("timestamp_precision", "SECOND"),
            ts_uncertainty="UTC_EVT_NO_MESSAGE_TEMPLATE",
            evidence_ids=[str(er.get("evidence_id") or er.get("original_source_path"))],
            record_ids=[_det_id("WREC", case_id, er.get("source_reference"))],
            source_refs=[str(er.get("source_reference") or "")],
            status="OBSERVED",
            alternatives=["Routine OS/application lifecycle event."],
            limitations=["Legacy EVT message template unavailable; raw event ID and strings only."],
        )
        activities.append(act)

    # ── 3. Installation Activities (Wise INSTALL.LOG) ──
    install_acts_by_base: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ir in install_log_records or []:
        pf = ir.get("parsed_fields") or {}
        if pf.get("log_format") != "WISE_INSTALLER_LOG":
            continue
        src_inst = str(pf.get("source_installer_path") or "")
        act = _make_activity(
            case_id=case_id,
            category="APPLICATION_INSTALLATION",
            action="WISE_INSTALL_RECORDED",
            obj=str(pf.get("application_title") or ir.get("original_source_path")),
            target=src_inst or None,
            actor_ref=None,
            ts_original=pf.get("install_timestamp_raw"),
            ts_normalized=None,
            ts_precision="MINUTE",
            ts_uncertainty="UNKNOWN_LOCAL_INFERRED_CDT_UTC_MINUS_0500",
            evidence_ids=[str(ir.get("evidence_id") or ir.get("original_source_path"))],
            record_ids=[_det_id("WREC", case_id, ir.get("source_reference"))],
            source_refs=[str(ir.get("source_reference") or "")],
            status="OBSERVED",
            alternatives=["Authorized software setup or lab benchmarking installation."],
            limitations=["Install log confirms installation only, not subsequent execution or intent."],
        )
        activities.append(act)
        if src_inst:
            install_acts_by_base[_norm_basename(src_inst)].append(act)

    # ── 4. Execution Activities (Windows XP Prefetch v17) ──
    pf_acts_by_base: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for pr in prefetch_records or []:
        pf = pr.get("parsed_fields") or {}
        exe = str(pf.get("executable_name") or "").lower()
        act = _make_activity(
            case_id=case_id,
            category="APPLICATION_EXECUTION",
            action="PREFETCH_LOADER_RECORDED",
            obj=str(pf.get("executable_name") or "UNKNOWN"),
            target=str(pf.get("prefetch_filename") or ""),
            actor_ref=None,
            ts_original=pr.get("timestamp_raw"),
            ts_normalized=pr.get("timestamp"),
            ts_precision="MICROSECOND",
            ts_uncertainty="LATEST_RUN_ONLY_UTC",
            evidence_ids=[str(pr.get("evidence_id") or pr.get("original_source_path"))],
            record_ids=[_det_id("WREC", case_id, pr.get("source_reference"))],
            source_refs=[str(pr.get("source_reference") or "")],
            status="OBSERVED",
            alternatives=["Program execution does not by itself prove malicious use or who initiated it."],
            limitations=[
                f"run_count={pf.get('run_count')}; XP Prefetch stores only the latest run timestamp.",
                "Referenced files prove loader association, not individual user file access.",
            ],
            extra={"run_count": pf.get("run_count"), "prefetch_hash": pf.get("prefetch_hash")},
        )
        activities.append(act)
        if exe:
            pf_acts_by_base[exe].append(act)
            # Corroborate installer Prefetch ↔ Wise INSTALL.LOG
            for inst_act in install_acts_by_base.get(exe, []):
                add_rel(
                    "APPLICATION_INSTALLATION_CORROBORATION",
                    inst_act["activity_id"],
                    act["activity_id"],
                    "INFERRED_FILENAME_MATCH",
                    f"Wise INSTALL.LOG source installer basename matches Prefetch executable '{exe}' (filename-only match; does not by itself prove identical binary instance).",
                    inst_act["supporting_evidence_ids"] + act["supporting_evidence_ids"],
                    inst_act["supporting_record_ids"] + act["supporting_record_ids"],
                )

    # ── 5. Deletion Activities (INFO2) + Exact SID & Installer Correlation ──
    info2_acts: List[Dict[str, Any]] = []
    for dr in info2_records or []:
        pf = dr.get("parsed_fields") or {}
        orig_name = str(pf.get("original_file_name") or "").lower()
        rsid = pf.get("recycler_sid")
        act = _make_activity(
            case_id=case_id,
            category="FILE_DELETION",
            action="RECYCLE_BIN_INFO2_RECORDED",
            obj=str(pf.get("original_file_name") or "UNKNOWN"),
            target=str(pf.get("original_full_path") or ""),
            actor_ref=rsid,
            ts_original=dr.get("timestamp_raw"),
            ts_normalized=dr.get("timestamp"),
            ts_precision="MICROSECOND",
            ts_uncertainty="UTC_FILETIME",
            evidence_ids=[str(dr.get("evidence_id") or dr.get("original_source_path"))],
            record_ids=[_det_id("WREC", case_id, dr.get("source_reference"))],
            source_refs=[str(dr.get("source_reference") or "")],
            status="OBSERVED",
            alternatives=["Routine desktop cleanup after installing software."],
            limitations=["Deletion metadata does NOT prove permanent destruction or deliberate concealment."],
        )
        activities.append(act)
        info2_acts.append(act)

        if rsid and rsid in sid_to_act:
            acct_act = sid_to_act[rsid]
            add_rel(
                "SAME_ACCOUNT_IDENTIFIER",
                acct_act["activity_id"],
                act["activity_id"],
                "OBSERVED_EXACT_IDENTIFIER",
                f"INFO2 RECYCLER folder SID matches SAM local account SID '{rsid}' (exact SID equality).",
                acct_act["supporting_evidence_ids"] + act["supporting_evidence_ids"],
                acct_act["supporting_record_ids"] + act["supporting_record_ids"],
            )

        # Match INFO2 installer filename against Prefetch executable basename
        for pf_act in pf_acts_by_base.get(orig_name, []):
            add_rel(
                "FILE_DELETION_REFERENCE",
                pf_act["activity_id"],
                act["activity_id"],
                "INFERRED_FILENAME_MATCH",
                f"Deleted installer filename '{orig_name}' matches Prefetch executable basename (filename-only match; does not prove identical binary instance).",
                pf_act["supporting_evidence_ids"] + act["supporting_evidence_ids"],
                pf_act["supporting_record_ids"] + act["supporting_record_ids"],
            )

    # ── 6. Exact Message-ID Correlation (Forte Agent ↔ Outlook Express DBX) ──
    agent_by_mid: Dict[str, Dict[str, Any]] = {}
    for ar in agent_records or []:
        if ar.get("is_duplicate_source"):
            continue
        pf = ar.get("parsed_fields") or {}
        mid = str(pf.get("message_id") or "").strip().lower()
        if not mid:
            continue
        act = _make_activity(
            case_id=case_id,
            category="COMMUNICATION_NEWSGROUP",
            action="AGENT_HEADER_RECOVERED_PARTIAL",
            obj=str(pf.get("subject") or mid),
            target=", ".join(pf.get("newsgroups") or []),
            actor_ref=None,
            ts_original=pf.get("date_raw"),
            ts_normalized=None,
            ts_precision="UNKNOWN",
            ts_uncertainty="RFC822_RAW_NOT_NORMALIZED",
            evidence_ids=[str(ar.get("evidence_id") or ar.get("original_source_path"))],
            record_ids=[_det_id("WREC", case_id, ar.get("source_reference"))],
            source_refs=[str(ar.get("source_reference") or "")],
            status="OBSERVED",
            alternatives=["Downloaded public Usenet/newsgroup article; not authored by account holder."],
            limitations=["Partial RFC header extraction from proprietary Forte Agent DAT store."],
        )
        activities.append(act)
        agent_by_mid[mid] = act

    shared_msg_rel_ids: List[str] = []
    shared_msg_ev_ids: Set[str] = set()
    shared_msg_rec_ids: Set[str] = set()
    for dr in dbx_records or []:
        pf = dr.get("parsed_fields") or {}
        mid = str(pf.get("message_id") or "").strip().lower()
        if mid and mid in agent_by_mid:
            ag_act = agent_by_mid[mid]
            d_act = _make_activity(
                case_id=case_id,
                category="COMMUNICATION_NEWSGROUP",
                action="DBX_MESSAGE_OBSERVED",
                obj=str(pf.get("subject") or mid),
                target=str(pf.get("newsgroups") or ""),
                actor_ref=None,
                ts_original=dr.get("timestamp_raw"),
                ts_normalized=dr.get("timestamp"),
                ts_precision=dr.get("timestamp_precision", "SECOND"),
                ts_uncertainty="DOWNLOADED_NEWSGROUP_CONTENT",
                evidence_ids=[str(dr.get("evidence_id") or dr.get("original_source_path"))],
                record_ids=[_det_id("WREC", case_id, dr.get("source_reference"))],
                source_refs=[str(dr.get("source_reference") or "")],
                status="OBSERVED",
                alternatives=["Downloaded public Usenet article stored in Outlook Express."],
                limitations=["Presence in DBX does not establish authorship by the local account holder."],
            )
            activities.append(d_act)
            rel = add_rel(
                "SAME_MESSAGE_IDENTIFIER",
                ag_act["activity_id"],
                d_act["activity_id"],
                "OBSERVED_EXACT_IDENTIFIER",
                f"Exact shared Message-ID '{mid}' observed in both Forte Agent DAT and Outlook Express DBX.",
                ag_act["supporting_evidence_ids"] + d_act["supporting_evidence_ids"],
                ag_act["supporting_record_ids"] + d_act["supporting_record_ids"],
            )
            shared_msg_rel_ids.append(rel["relationship_id"])
            shared_msg_ev_ids.update(rel["supporting_evidence_ids"])
            shared_msg_rec_ids.update(rel["supporting_record_ids"])

    # ── 7. Build Activity Chains (Overlapping/Independent — NOT forced into one narrative) ──
    chains: List[Dict[str, Any]] = []

    # Chain A: Software Installation -> Execution -> Installer Cleanup (Recycle Bin)
    inst_chain_rels = [r for r in relationships if r["relationship_type"] in ("APPLICATION_INSTALLATION_CORROBORATION", "FILE_DELETION_REFERENCE")]
    if inst_chain_rels:
        ev_ids = sorted({e for r in inst_chain_rels for e in r["supporting_evidence_ids"]})
        rec_ids = sorted({rc for r in inst_chain_rels for rc in r["supporting_record_ids"]})
        chains.append({
            "chain_id": _det_id("WCHN", case_id, "INSTALL_EXEC_DELETE"),
            "title": "Software Installation, Execution and Installer Cleanup Sequence",
            "category": "APPLICATION_LIFECYCLE",
            "relationship_ids": [r["relationship_id"] for r in inst_chain_rels],
            "supporting_evidence_ids": ev_ids,
            "supporting_record_ids": rec_ids,
            "observation_status": "OBSERVED",
            "summary": (
                "Links Wise installer records, Prefetch v17 execution entries, and Recycle Bin INFO2 "
                "installer-deletion entries via exact executable/installer filenames."
            ),
            "limitations": [
                "Prefetch v17 stores only the latest run timestamp; earlier runs are unobserved.",
                "Moving installers to Recycle Bin is consistent with routine cleanup and does not prove concealment.",
            ],
        })

    # Chain B: Exact Account SID Attribution (SAM <-> RECYCLER INFO2)
    sid_rels = [r for r in relationships if r["relationship_type"] == "SAME_ACCOUNT_IDENTIFIER"]
    if sid_rels:
        ev_ids = sorted({e for r in sid_rels for e in r["supporting_evidence_ids"]})
        rec_ids = sorted({rc for r in sid_rels for rc in r["supporting_record_ids"]})
        chains.append({
            "chain_id": _det_id("WCHN", case_id, "ACCOUNT_RECYCLER_SID"),
            "title": "Local Account SID to Recycle Bin Ownership Correlation",
            "category": "ACCOUNT_ACTIVITY",
            "relationship_ids": [r["relationship_id"] for r in sid_rels],
            "supporting_evidence_ids": ev_ids,
            "supporting_record_ids": rec_ids,
            "observation_status": "OBSERVED",
            "summary": "Matches SAM local account RID/SID directly to the Windows XP RECYCLER INFO2 folder SID.",
            "limitations": ["Account SID ownership does NOT establish the physical identity of the keyboard operator."],
        })

    # Chain C: Dual-Client Newsgroup Storage (Forte Agent <-> Outlook Express DBX)
    if shared_msg_rel_ids:
        chains.append({
            "chain_id": _det_id("WCHN", case_id, "DUAL_CLIENT_NEWSGROUPS"),
            "title": "Shared Usenet/Newsgroup Content Across Forte Agent and Outlook Express",
            "category": "COMMUNICATION_ACTIVITY",
            "relationship_ids": shared_msg_rel_ids,
            "supporting_evidence_ids": sorted(shared_msg_ev_ids),
            "supporting_record_ids": sorted(shared_msg_rec_ids),
            "observation_status": "OBSERVED",
            "summary": (
                f"Found {len(shared_msg_rel_ids)} exact shared Message-ID(s) stored in both "
                "Forte Agent DAT files and Outlook Express DBX newsgroup stores."
            ),
            "limitations": [
                "Downloaded Usenet messages do NOT establish authorship or endorsement by the account holder.",
                "Forte Agent parsing is partial (intact RFC-822 header blocks only).",
            ],
        })

    # ── 8. Distinguish Supporting Findings vs Actionable Leads (Zero forced leads!) ──
    hypotheses: List[Dict[str, Any]] = []
    supporting_findings: List[Dict[str, Any]] = []
    leads: List[Dict[str, Any]] = []

    rel_map = {r["relationship_id"]: r for r in relationships}

    for ch in chains:
        ch_act_ids = sorted({
            aid
            for rid in ch["relationship_ids"]
            if rid in rel_map
            for aid in (rel_map[rid]["source_activity_id"], rel_map[rid]["target_activity_id"])
        })
        hid = _det_id("WHYP", case_id, ch["chain_id"])
        hyp = {
            "hypothesis_id": hid,
            "case_id": case_id,
            "chain_id": ch["chain_id"],
            "statement": ch["summary"],
            "status": "SUPPORTED_BY_MULTIPLE_SOURCES" if len(ch["supporting_evidence_ids"]) >= 2 else "INSUFFICIENT_EVIDENCE",
            "supporting_observations": ch["relationship_ids"],
            "supporting_activity_ids": ch_act_ids,
            "contradictory_observations": [],
            "missing_evidence": negative_findings,
            "alternative_explanations": [
                "Authorized security testing, educational benchmarking, or routine system administration.",
                "Shared or unattended computer account use.",
            ],
            "unverified_assumptions": [
                "System clock and registry timezone remained consistent throughout August 2004.",
            ],
            "recommended_verification": [
                "Inspect original disk-image acquisition provenance and full filesystem MACB timeline.",
                "Corroborate against external ISP/network logs if lawfully available.",
            ],
        }
        hypotheses.append(hyp)

        # Classification policy (Task 6):
        # - Exact SID match & downloaded shared Usenet messages => SUPPORTING_FINDING (contextual correlation, NOT standalone suspicious lead)
        # - Multi-source installation/execution/deletion lifecycle => ACTIONABLE_LEAD (pending human review)
        if ch["category"] in ("ACCOUNT_ACTIVITY", "COMMUNICATION_ACTIVITY"):
            supporting_findings.append({
                "finding_id": _det_id("WFND", case_id, ch["chain_id"]),
                "case_id": case_id,
                "finding_kind": "SUPPORTING_FINDING",
                "title": ch["title"],
                "summary": ch["summary"],
                "supporting_evidence_ids": ch["supporting_evidence_ids"],
                "supporting_record_ids": ch["supporting_record_ids"],
                "supporting_relationship_ids": ch["relationship_ids"],
                "supporting_activity_ids": ch_act_ids,
                "classification_rationale": (
                    "Exact identifier correlation provides valuable forensic context "
                    "but does not independently establish suspicious or actionable misconduct."
                ),
            })
        else:
            lid = _det_id("WLEAD", case_id, ch["chain_id"])
            leads.append({
                "lead_id": lid,
                "case_id": case_id,
                "title": ch["title"],
                "plain_language_summary": ch["summary"],
                "reconstructed_activity_sequence": [ch["category"]],
                "investigative_relevance": f"Corroborated across {len(ch['supporting_evidence_ids'])} distinct evidence source(s).",
                "supporting_evidence_ids": ch["supporting_evidence_ids"],
                "supporting_record_ids": ch["supporting_record_ids"],
                "supporting_relationship_ids": ch["relationship_ids"],
                "supporting_activity_ids": ch_act_ids,
                "contradictory_evidence": [],
                "missing_evidence": negative_findings,
                "alternative_explanations": hyp["alternative_explanations"],
                "recommended_next_action": hyp["recommended_verification"][0],
                "evidence_strength": "HIGH" if len(ch["supporting_evidence_ids"]) >= 3 else "MODERATE",
                "investigative_priority": "MEDIUM",
                "confidence_rationale": (
                    "Uses filename-equality links across independent artifact families (inferred object identity, "
                    "not cryptographic binary hash equality); not a statistically validated probability."
                ),
                "human_review_status": "PENDING_REVIEW",
            })

    exact_rels = sum(1 for r in relationships if r["observation_status"] == "OBSERVED_EXACT_IDENTIFIER")
    inferred_rels = sum(1 for r in relationships if r["observation_status"] != "OBSERVED_EXACT_IDENTIFIER")

    return {
        "case_id": case_id,
        "activities_count": len(activities),
        "activities": activities,
        "relationships_count": len(relationships),
        "observed_relationships_count": exact_rels,
        "inferred_relationships_count": inferred_rels,
        "relationships_by_status": {
            "OBSERVED_EXACT_IDENTIFIER": exact_rels,
            "INFERRED_FILENAME_MATCH": inferred_rels,
        },
        "relationships": relationships,
        "chains_count": len(chains),
        "activity_chains": chains,
        "hypotheses_count": len(hypotheses),
        "hypotheses": hypotheses,
        "supporting_findings_count": len(supporting_findings),
        "supporting_findings": supporting_findings,
        "leads_count": len(leads),
        "leads": leads,
        "false_positive_exclusions": fp_exclusions,
        "negative_findings": negative_findings,
        "insufficient_evidence": len(hypotheses) == 0,
    }
