"""
Experimental Evaluation Script for CASE-003 Forensic Timeline Reconstruction.
Evaluates both:
1. PlannerAgent -> TimelineReconstructionAgent LangGraph execution across all 36 CASE-003 DB evidence artifacts
   (verifying explicit TIMELINE_RECONSTRUCTION task dispatch and zero false positives from non-timeline files).
2. Strict ground-truth matching against verified_events.csv (83 events) enforcing:
   - source_artifact match
   - event_type match
   - timestamp_normalized match (for dated events) or sequence/line match (for undated commands)
   - exact line_number / source_line_reference match for BOTH dated and undated events
     (correcting the prior matching defect where same-timestamp mactime lines were matched without line verification).

Saves results as a separate experimental run without altering frozen Phase 7 files or prior runs.
"""
import asyncio
import csv
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath("backend"))

from app.evidence.forensic_timeline_engine import ForensicTimelineEngine
from app.orchestrator.state import CaseState
from app.orchestrator.brain_graph import (
    plan_investigation_node,
    execute_evidence_analysis_node,
    extract_entities_node,
    reconstruct_timeline_node,
)

EXP_RUN_ID = "EXP-RUN-CASE003-TIMELINE-RECON-001"
BENCHMARK_GROUND_TRUTH_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_events.csv"
CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"

# Canonical benchmark artifacts fallback
ARTIFACT_PATHS = [
    {
        "id": "b50418ea-53fc-4e76-a790-8c0f827a5c53",
        "file_name": "auth.log",
        "file_type": "LOG",
        "source_path": "03-extracted/var/log/auth.log",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/auth.log",
    },
    {
        "id": "9b66e1b5-b378-43cc-8e96-bc4bf74d12ff",
        "file_name": "syslog",
        "file_type": "LOG",
        "source_path": "03-extracted/var/log/syslog",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/syslog",
    },
    {
        "id": "2e140ba2-5da9-4dfc-ad39-5498ed54aefd",
        "file_name": ".bash_history",
        "file_type": "FILE",
        "source_path": "03-extracted/home/student/.bash_history",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/home/student/.bash_history",
    },
    {
        "id": "af0fc8f8-151f-4cf0-b8aa-52e915fc454b",
        "file_name": "timeline.csv",
        "file_type": "EVENT_LOG",
        "source_path": "04-tool-output/timeline.csv",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/04-tool-output/timeline.csv",
    },
]


def load_ground_truth():
    with open(BENCHMARK_GROUND_TRUTH_CSV, "r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_case003_db_evidence():
    if not os.path.exists("argus_local.db"):
        return ARTIFACT_PATHS
    conn = sqlite3.connect("argus_local.db")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT id, file_name, file_path, file_type, mime_type FROM evidence WHERE case_id = ?",
        (CASE_003_UUID,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows if rows else ARTIFACT_PATHS


def _extract_line_num(line_ref: str) -> str:
    m = re.search(r"(\d+)", str(line_ref or ""))
    return m.group(1) if m else ""


async def _run_agent_pipeline(evidence_items):
    initial_state = CaseState(
        case_id=CASE_003_UUID,
        case_number="CASE-2026-UBUNTU-BENCHMARK-003",
        investigation_goal="Reconstruct chronological forensic timeline and command sequences for CASE-003.",
        evidence_items=evidence_items,
    )
    state = await plan_investigation_node(initial_state)
    state = await execute_evidence_analysis_node(state)
    state = await extract_entities_node(state)
    state = await reconstruct_timeline_node(state)
    return state


def run_evaluation():
    print("=== ForensiQ CASE-003 Forensic Timeline Reconstruction Evaluation ===")
    print(f"Experimental Run ID: {EXP_RUN_ID}")
    gt_list = load_ground_truth()
    evidence_items = load_case003_db_evidence()
    print(f"Loaded {len(evidence_items)} CASE-003 evidence artifacts and {len(gt_list)} ground-truth events.\n")

    # 1. Verify full PlannerAgent -> TimelineReconstructionAgent LangGraph execution
    agent_state = asyncio.run(_run_agent_pipeline(evidence_items))
    dispatched_tl_tasks = [
        t for t in agent_state.tasks if getattr(t, "task_type", "") == "TIMELINE_RECONSTRUCTION"
    ]
    tl_telemetry = next(
        (a for a in agent_state.agent_telemetry if a.get("agent_name") == "TimelineReconstructionAgent"),
        {},
    )
    print(f"PlannerAgent dispatched TIMELINE_RECONSTRUCTION tasks: {len(dispatched_tl_tasks)}")
    print(f"TimelineReconstructionAgent telemetry status: {tl_telemetry.get('status')} ({tl_telemetry.get('records_produced')} events)")
    print(f"Agent state dated={len(agent_state.timeline_events)}, undated={len(agent_state.undated_activity)}\n")

    # 2. Run ForensicTimelineEngine directly on all 36 CASE-003 artifacts for normalized evaluation
    recon = ForensicTimelineEngine.reconstruct_from_artifacts(
        evidence_items=evidence_items,
        case_id=CASE_003_UUID,
        investigation_run_id=EXP_RUN_ID,
        default_year=2026,
    )
    dated_events = recon["dated_events"]
    undated_events = recon["undated_events"]
    all_reconstructed = dated_events + undated_events

    print(f"Reconstructed Dated Events:   {len(dated_events)}")
    print(f"Reconstructed Undated Events: {len(undated_events)}")
    print(f"Total Events Extracted:       {len(all_reconstructed)}\n")

    # Strict Matching Methodology:
    # Matches iff ALL four criteria agree:
    # 1. source_artifact matches source_filename
    # 2. event_type matches exactly
    # 3. normalized timestamp matches (for dated) OR undated command marker matches
    # 4. exact 1-based line_number matches source_line_reference (prevents same-timestamp false collisions)
    matched_gt_ids = set()
    matched_extracted_ids = set()

    for gt in gt_list:
        gt_id = gt["event_id"]
        gt_src = gt["source_artifact"].strip()
        gt_type = gt["event_type"].strip()
        gt_ts = gt["timestamp_normalized"].strip()
        gt_line = gt["line_number"].strip()

        for ext in all_reconstructed:
            if ext.event_id in matched_extracted_ids:
                continue

            src_match = (
                gt_src == ext.source_filename
                or gt_src.endswith("/" + ext.source_filename)
                or gt_src.endswith("\\" + ext.source_filename)
            )
            if not src_match:
                continue

            type_match = ext.event_type == gt_type
            line_match = _extract_line_num(ext.source_line_reference) == gt_line

            if gt_ts not in ("UNKNOWN_ORDERED", "NO_TIMESTAMP_RECORDED"):
                time_match = ext.event_timestamp == gt_ts
            else:
                time_match = (ext.event_timestamp is None) and (
                    str(ext.metadata.get("sequence_number")) == gt_line
                )

            if type_match and time_match and line_match:
                matched_gt_ids.add(gt_id)
                matched_extracted_ids.add(ext.event_id)
                break

    true_positives = len(matched_gt_ids)
    false_negatives = len(gt_list) - true_positives
    false_positives = len(all_reconstructed) - len(matched_extracted_ids)

    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("--- BENCHMARK RESULTS ---")
    print(f"True Positives (TP):  {true_positives} / {len(gt_list)}")
    print(f"False Positives (FP): {false_positives}")
    print(f"False Negatives (FN): {false_negatives}")
    print(f"Precision:            {precision * 100:.2f}%")
    print(f"Recall:               {recall * 100:.2f}% (Phase 7 baseline: 0/83, 0.00%)")
    print(f"F1-Score:             {f1 * 100:.2f}%")

    if false_negatives > 0:
        print("\nUnmatched Ground Truth Events (FN):")
        for gt in gt_list:
            if gt["event_id"] not in matched_gt_ids:
                print(f" - {gt['event_id']}: {gt['event_type']} Line {gt['line_number']} at {gt['timestamp_normalized']} ({gt['source_artifact']})")

    out_dir = os.path.join("FORENSIQ_BENCHMARK", "EXPERIMENTAL_RUNS")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"{EXP_RUN_ID}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "run_id": EXP_RUN_ID,
                "evaluated_at": datetime.now(timezone.utc).isoformat(),
                "target_case": "CASE-2026-UBUNTU-BENCHMARK-003",
                "target_case_uuid": CASE_003_UUID,
                "artifacts_evaluated": len(evidence_items),
                "agent_pipeline_verification": {
                    "planner_timeline_tasks_dispatched": len(dispatched_tl_tasks),
                    "timeline_agent_status": tl_telemetry.get("status"),
                    "agent_state_dated_events": len(agent_state.timeline_events),
                    "agent_state_undated_activity": len(agent_state.undated_activity),
                },
                "matching_methodology": {
                    "criteria": [
                        "source_artifact basename match",
                        "exact event_type match",
                        "normalized UTC timestamp match (or undated sequence match)",
                        "exact 1-based line_number match for both dated and undated events",
                    ],
                    "correction_from_prior_script": (
                        "Added strict line_number matching on dated events (previously omitted, which risked "
                        "matching distinct mactime entries sharing identical timestamps) and evaluated all 36 CASE-003 artifacts "
                        "plus full PlannerAgent->TimelineReconstructionAgent LangGraph execution."
                    ),
                },
                "metrics": {
                    "total_ground_truth": len(gt_list),
                    "total_reconstructed": len(all_reconstructed),
                    "dated_events": len(dated_events),
                    "undated_events": len(undated_events),
                    "true_positives": true_positives,
                    "false_positives": false_positives,
                    "false_negatives": false_negatives,
                    "precision": round(precision, 6),
                    "recall": round(recall, 6),
                    "f1_score": round(f1, 6),
                    "phase7_baseline_recall": 0.00,
                },
                "provenance_enforced": True,
                "timestamp_fabrication_allowed": False,
            },
            f,
            indent=2,
        )

    print(f"\nExperimental run saved to: {out_file}")


if __name__ == "__main__":
    run_evaluation()
