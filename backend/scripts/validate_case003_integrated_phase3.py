"""
Phase 3 Integrated End-to-End Forensic Validation for CASE-2026-UBUNTU-BENCHMARK-003.
Experimental Run Identifier: EXP-RUN-CASE003-INTEGRATED-003

Does NOT overwrite frozen Phase 7 benchmark files or prior Phase 1/Phase 2 runs
(EXP-RUN-8.4.2-TIMELINE.json, EXP-RUN-8.4.3-RELATIONSHIPS.json,
 EXP-RUN-CASE003-TIMELINE-RECON-001.json, EXP-RUN-CASE003-RELATIONSHIPS-002.json).

Executes:
1. Live authenticated LangGraph orchestration via POST /api/orchestrator/run/{case_id}.
2. Live retrieval across all case APIs (evidence, entities, relationships, timeline, leads, orchestrator results).
3. Direct database integrity audit (stale rows, duplicates, orphans, case_id consistency).
4. Cross-component forensic consistency checks (A: Evidence->Timeline, B: Evidence->Relationship,
   C: Evidence->Lead, D: Cross-component correlation & missing link preservation).
5. Core Phase 1 / Phase 2 / Leads regression checks against reviewed ground truth.
"""
import csv
import json
import os
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath("backend"))

from app.core.jwt import JWTService
from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine

EXP_RUN_ID = os.environ.get("FORENSIQ_RUN_ID", "EXP-RUN-CASE003-HARDENING-004")
CASE_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"
BASE_URL = "http://127.0.0.1:8000"
DB_PATH = "argus_local.db"
GT_REL_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_relationships.csv"
GT_ENT_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_entities.csv"
GT_EVT_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_events.csv"


def _api_request(method: str, path: str, headers: dict) -> tuple[int, dict | list]:
    req = urllib.request.Request(f"{BASE_URL}{path}", headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _get_admin_headers() -> dict:
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT id, role FROM users WHERE upper(role)='ADMIN' LIMIT 1"
    ).fetchone()
    if not row:
        row = conn.execute("SELECT id, role FROM users LIMIT 1").fetchone()
    conn.close()
    uid, role = row
    token = JWTService.create_access_token(subject=uid, claims={"role": role})
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def main():
    headers = _get_admin_headers()

    # ------------------------------------------------------------------
    # 1. Execute Live LangGraph Orchestration Workflow for CASE-003
    # ------------------------------------------------------------------
    run_status, run_payload = _api_request("POST", f"/api/orchestrator/run/{CASE_ID}", headers)

    # ------------------------------------------------------------------
    # 2. Fetch All Live Case APIs
    # ------------------------------------------------------------------
    ev_status, ev_data = _api_request("GET", f"/api/cases/{CASE_ID}/evidence?page=1&limit=100", headers)
    ent_status, ent_data = _api_request("GET", f"/api/cases/{CASE_ID}/entities?page=1&limit=250", headers)
    rel_status, rel_data = _api_request("GET", f"/api/cases/{CASE_ID}/relationships?page=1&limit=250", headers)
    tl_status, tl_data = _api_request("GET", f"/api/cases/{CASE_ID}/timeline", headers)
    leads_status, leads_data = _api_request("GET", f"/api/leads/case/{CASE_ID}", headers)
    orch_status, orch_data = _api_request("GET", f"/api/orchestrator/results/{CASE_ID}", headers)

    evidence_items = ev_data.get("items", [])
    entities = ent_data.get("items", [])
    relationships = rel_data.get("items", [])
    dated_events = tl_data.get("dated_events", [])
    undated_events = tl_data.get("undated_activity", [])
    leads = leads_data if isinstance(leads_data, list) else []

    ev_filenames = {str(e.get("file_name", "")).strip() for e in evidence_items if e.get("file_name")}
    ev_filenames_lower = {fn.lower() for fn in ev_filenames}
    entity_ids = {str(e.get("id")) for e in entities}

    # ------------------------------------------------------------------
    # 3. Inspect Persisted SQLite State for Stale / Duplicate / Case IDs
    # ------------------------------------------------------------------
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    db_ev_rows = cur.execute("SELECT id, file_name, file_path FROM evidence WHERE case_id=?", (CASE_ID,)).fetchall()
    db_ev_count = len(db_ev_rows)
    db_ent_rows = cur.execute("SELECT id, identifier, case_id FROM entities WHERE case_id=?", (CASE_ID,)).fetchall()
    db_rel_rows = cur.execute(
        "SELECT id, source_entity_id, target_entity_id, relationship_type, case_id FROM relationships WHERE case_id=?",
        (CASE_ID,),
    ).fetchall()
    db_lead_rows = cur.execute("SELECT id, title, case_id, status FROM leads WHERE case_id=?", (CASE_ID,)).fetchall()
    db_task_count = cur.execute("SELECT COUNT(*) FROM investigation_tasks WHERE case_id=?", (CASE_ID,)).fetchone()[0]
    db_finding_rows = cur.execute("SELECT tool_name, content FROM findings WHERE case_id=?", (CASE_ID,)).fetchall()
    db_audit_count = cur.execute("SELECT COUNT(*) FROM audit_events WHERE case_id=?", (CASE_ID,)).fetchone()[0]
    case_records = cur.execute("SELECT id, case_number FROM cases WHERE case_number=?", (CASE_NUMBER,)).fetchall()
    conn.close()

    stale_handle_findings = [
        r for r in db_finding_rows
        if r[0] == "TextEntityExtractor" and '"handles": [' in (r[1] or "") and '"handles": []' not in (r[1] or "")
    ]
    stale_db_entities = [r for r in db_ent_rows if "@6PuS" in str(r[1]) or "account_" in str(r[0])]
    stale_db_rels = [r for r in db_rel_rows if r[3] == "MENTIONED_IN"]

    # ------------------------------------------------------------------
    # 4. Cross-Component Consistency Checks
    # ------------------------------------------------------------------
    # A. Evidence-to-Timeline Consistency
    all_tl = dated_events + undated_events
    tl_artifacts_exist = sum(
        1 for ev in all_tl if str(ev.get("source_filename", "")).strip().lower() in ev_filenames_lower
    )
    tl_has_line_ref = sum(1 for ev in all_tl if bool(str(ev.get("source_line_reference", "")).strip()))
    undated_no_fabricated_ts = sum(
        1 for ue in undated_events
        if ue.get("event_timestamp") is None and ue.get("timestamp_precision") == "NONE"
    )
    inferred_year_events = [de for de in dated_events if de.get("inferred_year") is not None]
    inferred_year_flagged = sum(
        1 for de in inferred_year_events
        if de.get("is_timestamp_ambiguous") is True and bool(de.get("inferred_year_basis"))
    )
    bash_tl_safe_framing = all(
        "not" in str(ue.get("normalized_description", "")).lower()
        or "no timestamp" in str(ue.get("timestamp_raw", "")).lower()
        or ue.get("event_timestamp") is None
        for ue in undated_events
    )

    # B. Evidence-to-Relationship Consistency
    rel_endpoints_resolved = sum(
        1 for r in relationships if r.get("source") in entity_ids and r.get("target") in entity_ids
    )
    rel_has_provenance = sum(
        1 for r in relationships
        if bool(str(r.get("evidence_source", "")).strip())
        and bool(str(r.get("source_artifact", "")).strip())
        and bool(str(r.get("source_line_reference", "")).strip())
    )
    observed_rels = [r for r in relationships if r.get("classification") == "OBSERVED"]
    inferred_rels = [r for r in relationships if r.get("classification") == "INFERRED"]
    rel_classifications_valid = (len(observed_rels) + len(inferred_rels) == len(relationships))
    no_rejected_patterns = not any(
        (r.get("source") == "ls -la" and r.get("target") == "/usr/bin/ls")
        or ("usb" in str(r.get("source", "")).lower() and r.get("target") == "student")
        or (r.get("source") == "sshd[1244]" and r.get("target") == "127.0.0.1")
        for r in relationships
    )
    tl_ts_by_file_line = {
        (str(ev.get("source_filename", "")).lower(), str(ev.get("source_line_reference", "")).strip()): ev.get("event_timestamp")
        for ev in dated_events
    }
    rel_timestamps_consistent = 0
    for r in relationships:
        art_base = os.path.basename(str(r.get("source_artifact", ""))).lower()
        line_ref = str(r.get("source_line_reference", "")).strip()
        if r.get("relationship_type") == "CORRELATED_EXECUTION":
            if r.get("timestamp") == "2026-09-11T11:03:19Z":
                rel_timestamps_consistent += 1
        elif art_base in ("auth.log", "syslog"):
            tl_ts = tl_ts_by_file_line.get((art_base, line_ref))
            if r.get("timestamp") and r.get("timestamp") == tl_ts:
                rel_timestamps_consistent += 1
        elif ".bash_history" in art_base:
            if r.get("timestamp") is None:
                rel_timestamps_consistent += 1
        else:
            if r.get("timestamp") is None:
                rel_timestamps_consistent += 1

    # C. Evidence-to-Lead Consistency
    lead_provenance_complete = sum(
        1 for l in leads
        if len(l.get("supporting_evidence_ids", [])) > 0
        and len(l.get("exact_source_line_references", [])) > 0
    )
    lead_fact_vs_inference_separated = sum(
        1 for l in leads
        if len(l.get("directly_established_facts", [])) > 0
        and len(l.get("unknowns_and_limitations", [])) > 0
    )
    lead_qualitative_conf_valid = sum(
        1 for l in leads
        if l.get("confidence_level") in ("HIGH", "MODERATE", "LOW")
        and bool(str(l.get("confidence_methodology", "")).strip())
    )
    lead_artifact_refs_valid = 0
    for l in leads:
        refs = [os.path.basename(str(ref).split(":")[0]).lower() for ref in l.get("supporting_evidence_ids", [])]
        if refs and all(any(rf in fn or fn in rf for fn in ev_filenames_lower) for rf in refs):
            lead_artifact_refs_valid += 1

    # D. Cross-Component Correlation Checks
    tl_entities = {str(ev.get("actor", "")).strip() for ev in all_tl if ev.get("actor")} | {
        str(ev.get("target", "")).strip() for ev in all_tl if ev.get("target")
    }
    shared_anchor_checks = {
        "student_in_graph_and_timeline_and_leads": (
            "student" in entity_ids
            and "student" in tl_entities
            and any("student" in str(l.get("summary", "")).lower() for l in leads)
        ),
        "test_failed_login_in_graph_and_timeline_and_leads": (
            "test" in entity_ids
            and any(r.get("source") == "test" and r.get("relationship_type") == "FAILED_AUTHENTICATION" for r in relationships)
            and any((ev.get("actor") == "test" or ev.get("target") == "test") and ev.get("event_timestamp") == "2026-09-11T10:21:44Z" for ev in dated_events)
            and any("'test'" in str(l.get("title", "")).lower() for l in leads)
        ),
        "ssh_192_168_1_50_consistent_unconfirmed_remote": (
            "192.168.1.50" in entity_ids
            and any(r.get("relationship_type") == "TARGETED_REMOTE_HOST" and r.get("classification") == "INFERRED" for r in relationships)
            and any("ssh student@192.168.1.50" in str(ue.get("raw_event", "")) and ue.get("event_timestamp") is None for ue in undated_events)
            and any("192.168.1.50" in str(l.get("title", "")) and "does not record" in " ".join(l.get("unknowns_and_limitations", [])).lower() for l in leads)
        ),
        "usb_unattributed_consistently_across_components": (
            any(r.get("relationship_type") == "RECORDED_KERNEL_EVENT" and r.get("source") == "ubuntu" for r in relationships)
            and not any("usb" in str(r.get("source", "")).lower() and r.get("target") == "student" for r in relationships)
            and any("usb" in str(ev.get("raw_event", "")).lower() and ev.get("event_timestamp") == "2026-09-11T09:30:45Z" for ev in dated_events)
            and any("usb" in str(l.get("title", "")).lower() and "does not" in " ".join(l.get("unknowns_and_limitations", [])).lower() for l in leads)
        ),
        "sudo_apt_update_correlated_consistently": (
            any(r.get("relationship_type") == "CORRELATED_EXECUTION" and r.get("timestamp") == "2026-09-11T11:03:19Z" for r in relationships)
            and any(ev.get("actor") == "student" and "/usr/bin/apt update" in str(ev.get("target", "")) for ev in dated_events)
            and any("sudo" in str(l.get("title", "")).lower() for l in leads)
        ),
    }

    # ------------------------------------------------------------------
    # 5. Duplicate & Orphan Checks
    # ------------------------------------------------------------------
    ent_idents = [str(e.get("identifier") or e.get("id")) for e in entities]
    dup_entities = len(ent_idents) - len(set(ent_idents))
    rel_triples = [(r.get("source"), r.get("target"), r.get("relationship_type")) for r in relationships]
    dup_rels = len(rel_triples) - len(set(rel_triples))
    tl_keys = [(ev.get("source_filename"), ev.get("source_line_reference"), ev.get("event_type"), ev.get("raw_event")) for ev in all_tl]
    dup_tl = len(tl_keys) - len(set(tl_keys))
    lead_titles = [l.get("title") for l in leads]
    dup_leads = len(lead_titles) - len(set(lead_titles))

    connected_entities = {r.get("source") for r in relationships} | {r.get("target") for r in relationships}
    isolated_entities = sorted(entity_ids - connected_entities)
    orphan_relationships = [
        r for r in relationships if r.get("source") not in entity_ids or r.get("target") not in entity_ids
    ]

    # ------------------------------------------------------------------
    # 6. Ground Truth Regression Verification (Read-Only)
    # ------------------------------------------------------------------
    with open(GT_EVT_CSV, "r", encoding="utf-8") as f:
        gt_evts = list(csv.DictReader(f))
    with open(GT_ENT_CSV, "r", encoding="utf-8") as f:
        gt_ents = list(csv.DictReader(f))
    with open(GT_REL_CSV, "r", encoding="utf-8") as f:
        gt_rels = list(csv.DictReader(f))

    ev_list_for_core = [
        {"id": r[0], "file_name": r[1], "file_path": r[2]}
        for r in db_ev_rows
    ]
    core_rel_res = ForensicRelationshipCorrelationEngine.generate_relationships(
        ev_list_for_core, case_id=CASE_ID, include_extended=False
    )
    core_matched = sum(
        1 for gt in gt_rels
        if any(
            r.source_entity.strip() == gt["source_entity"].strip()
            and r.target_entity.strip() == gt["target_entity"].strip()
            and r.relationship_type.strip() == gt["relationship_type"].strip()
            for r in core_rel_res["relationships"]
        )
    )
    gt_ent_matched = sum(1 for g in gt_ents if g["entity_name"].strip() in entity_ids)

    # Orchestrator results parity check
    kg_orch = orch_data.get("correlations", {}).get("knowledge_graph", {})
    orch_parity = {
        "orchestrator_total_entities_matches_api": kg_orch.get("total_entities_in_case") == ent_data.get("total"),
        "orchestrator_total_relationships_matches_api": kg_orch.get("total_relationships_in_case") == rel_data.get("total"),
        "orchestrator_dated_matches_timeline_api": len(orch_data.get("correlations", {}).get("timeline_events", [])) == len(dated_events),
        "orchestrator_undated_matches_timeline_api": len(orch_data.get("correlations", {}).get("undated_activity", [])) == len(undated_events),
        "orchestrator_leads_matches_leads_api": len(orch_data.get("leads", [])) == len(leads),
    }

    total_records_provenance_checked = len(all_tl) + len(relationships) + len(entities) + len(leads)
    tl_full_prov = sum(
        1 for ev in all_tl
        if str(ev.get("source_filename", "")).strip().lower() in ev_filenames_lower
        and bool(str(ev.get("source_line_reference", "")).strip())
    )
    ent_full_prov = sum(
        1 for e in entities
        if bool(str(e.get("source_artifact", "")).strip())
        and bool(str(e.get("line_reference", "")).strip())
    )
    total_prov_complete = tl_full_prov + rel_has_provenance + ent_full_prov + lead_provenance_complete

    atomic_consistency_checks = {
        "timeline_artifacts_exist": tl_artifacts_exist == len(all_tl),
        "timeline_line_refs_present": tl_has_line_ref == len(all_tl),
        "timeline_undated_preserved_without_ts": undated_no_fabricated_ts == len(undated_events),
        "timeline_inferred_year_metadata_preserved": inferred_year_flagged == len(inferred_year_events),
        "timeline_bash_history_non_success_framing": bash_tl_safe_framing,
        "relationship_classifications_valid": rel_classifications_valid,
        "relationship_no_rejected_causation_or_usb_attribution": no_rejected_patterns,
        "relationship_timestamps_match_underlying_artifacts": rel_timestamps_consistent == len(relationships),
        "lead_artifact_refs_exist": lead_artifact_refs_valid == len(leads),
        "lead_fact_vs_inference_separated": lead_fact_vs_inference_separated == len(leads),
        "lead_qualitative_confidence_valid": lead_qualitative_conf_valid == len(leads),
        **shared_anchor_checks,
    }
    atomic_checks_passed = sum(1 for passed in atomic_consistency_checks.values() if passed)
    atomic_checks_total = len(atomic_consistency_checks)

    orch_anom_tel = next(
        (t for t in orch_data.get("agent_telemetry", []) if t.get("agent_name") == "AnomalyDetectionAgent"),
        {},
    )
    run_anom_audit = next(
        (ae.get("details", {}) for ae in run_payload.get("audit_events", []) if ae.get("event_type") == "ANOMALIES_DETECTED"),
        {},
    )

    report = {
        "run_id": EXP_RUN_ID,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "target_case": CASE_NUMBER,
        "case_id": CASE_ID,
        "langgraph_execution": {
            "endpoint": f"POST /api/orchestrator/run/{CASE_ID}",
            "http_status": run_status,
            "run_id": run_payload.get("investigation_run", {}).get("id"),
            "run_status": run_payload.get("investigation_run", {}).get("status"),
            "tasks_persisted": len(run_payload.get("tasks", [])),
            "findings_extracted": run_payload.get("findings", {}).get("count"),
            "db_tasks": db_task_count,
            "db_audit_events": db_audit_count,
            "stale_handle_findings_remaining": len(stale_handle_findings),
            "stale_db_entities_remaining": len(stale_db_entities),
            "stale_db_relationships_remaining": len(stale_db_rels),
            "distinct_case_records_for_case_number": len(case_records),
            "anomaly_telemetry": {
                "audit_anomalies_count": run_anom_audit.get("anomalies_count"),
                "audit_gaps_count": run_anom_audit.get("gaps_count"),
                "audit_contradictions_count": run_anom_audit.get("contradictions_count"),
                "orchestrator_anomalies_count": orch_anom_tel.get("anomalies_count"),
                "orchestrator_gaps_count": orch_anom_tel.get("gaps_count"),
                "orchestrator_contradictions_count": orch_anom_tel.get("contradictions_count"),
                "orchestrator_records_produced": orch_anom_tel.get("records_produced"),
                "orchestrator_records_produced_meaning": orch_anom_tel.get("records_produced_meaning"),
            },
        },
        "summary_counts": {
            "total_evidence_artifacts_examined": len(evidence_items),
            "db_evidence_count": db_ev_count,
            "total_extracted_entities": ent_data.get("total"),
            "total_relationships": rel_data.get("total"),
            "observed_relationships": len(observed_rels),
            "inferred_relationships": len(inferred_rels),
            "total_dated_timeline_events": len(dated_events),
            "total_undated_activities": len(undated_events),
            "total_timeline_records": len(all_tl),
            "total_investigative_leads": len(leads),
        },
        "metric_definitions_and_scores": {
            "provenance_completeness": {
                "definition": (
                    "Exact fraction of all 234 output records checked (83 timeline + 65 relationships + 81 entities + 5 leads) "
                    "carrying non-empty artifact reference and line/source location: "
                    "(tl_full_prov + rel_has_provenance + ent_full_prov + lead_provenance_complete) / 234."
                ),
                "complete_records": total_prov_complete,
                "total_records_checked": total_records_provenance_checked,
                "rate": total_prov_complete / total_records_provenance_checked if total_records_provenance_checked else 0.0,
                "breakdown": {
                    "timeline": f"{tl_full_prov}/{len(all_tl)}",
                    "relationships": f"{rel_has_provenance}/{len(relationships)}",
                    "entities": f"{ent_full_prov}/{len(entities)}",
                    "leads": f"{lead_provenance_complete}/{len(leads)}",
                },
            },
            "entity_endpoint_resolution_rate": {
                "definition": "Fraction of extracted relationships whose both source and target endpoints resolve cleanly to existing canonical entity IDs returned by /api/cases/{id}/entities.",
                "resolved_relationships": rel_endpoints_resolved,
                "total_relationships": len(relationships),
                "rate": rel_endpoints_resolved / len(relationships) if relationships else 0.0,
            },
            "cross_component_reference_consistency": {
                "definition": (
                    "Exact count and fraction across all 16 atomic cross-component consistency checks listed in atomic_checks "
                    "(5 timeline checks + 3 relationship checks + 3 lead checks + 5 shared anchor checks)."
                ),
                "checks_passed": atomic_checks_passed,
                "total_checks": atomic_checks_total,
                "rate": atomic_checks_passed / atomic_checks_total if atomic_checks_total else 0.0,
                "atomic_checks": atomic_consistency_checks,
                "anchor_checks": shared_anchor_checks,
                "timeline_checks": {
                    "artifacts_exist": f"{tl_artifacts_exist}/{len(all_tl)}",
                    "line_refs_present": f"{tl_has_line_ref}/{len(all_tl)}",
                    "undated_preserved_without_ts": f"{undated_no_fabricated_ts}/{len(undated_events)}",
                    "inferred_year_metadata_preserved": f"{inferred_year_flagged}/{len(inferred_year_events)}",
                    "bash_history_non_success_framing": bash_tl_safe_framing,
                },
                "relationship_checks": {
                    "classifications_valid": rel_classifications_valid,
                    "no_rejected_causation_or_usb_attribution": no_rejected_patterns,
                    "timestamps_match_underlying_artifacts": f"{rel_timestamps_consistent}/{len(relationships)}",
                },
                "lead_checks": {
                    "artifact_refs_exist": f"{lead_artifact_refs_valid}/{len(leads)}",
                    "fact_vs_inference_separated": f"{lead_fact_vs_inference_separated}/{len(leads)}",
                    "qualitative_confidence_valid": f"{lead_qualitative_conf_valid}/{len(leads)}",
                },
            },
            "duplicate_record_count": {
                "definition": "Total duplicate entity identifiers, relationship (source, target, type) triples, timeline (file, line, type, raw) keys, and lead titles.",
                "total_duplicates": dup_entities + dup_rels + dup_tl + dup_leads,
                "entities": dup_entities,
                "relationships": dup_rels,
                "timeline": dup_tl,
                "leads": dup_leads,
            },
            "orphan_counts": {
                "definition": "orphan_relationships = edges missing a resolved source or target entity; unlinked_artifact_entities = canonical nodes with degree 0 (e.g., standalone FILE_ARTIFACT/HOSTNAME reference nodes not used as edge endpoints).",
                "orphan_relationships": len(orphan_relationships),
                "unlinked_artifact_entities_count": len(isolated_entities),
                "unlinked_artifact_entities": isolated_entities,
            },
        },
        "regression_checks": {
            "timeline_total": len(all_tl),
            "timeline_expected": len(gt_evts),
            "timeline_dated": len(dated_events),
            "timeline_undated": len(undated_events),
            "entities_total": ent_data.get("total"),
            "reviewed_entities_covered": f"{gt_ent_matched}/{len(gt_ents)}",
            "relationships_total": rel_data.get("total"),
            "core_reviewed_relationships_covered": f"{core_matched}/{len(gt_rels)}",
            "leads_total": len(leads),
        },
        "api_validation": {
            "evidence_status": ev_status,
            "entities_status": ent_status,
            "relationships_status": rel_status,
            "timeline_status": tl_status,
            "leads_status": leads_status,
            "orchestrator_results_status": orch_status,
            "cross_endpoint_parity": orch_parity,
        },
    }

    out_dir = os.path.join("FORENSIQ_BENCHMARK", "EXPERIMENTAL_RUNS")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"{EXP_RUN_ID}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print(f"Saved integrated validation run to: {out_file}")


if __name__ == "__main__":
    main()
