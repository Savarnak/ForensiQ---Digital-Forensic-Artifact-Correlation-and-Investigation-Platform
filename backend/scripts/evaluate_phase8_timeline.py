"""
Experimental Evaluation Script for Phase 8.4.2 Forensic Timeline Reconstruction.
Experimental Run Identifier: EXP-RUN-8.4.2-TIMELINE
Target Case: CASE-2026-UBUNTU-BENCHMARK-003

Evaluates reconstructed timeline events against ground truth (verified_events.csv).
Calculates True Positives, False Positives, False Negatives, Precision, Recall, and F1.
Does not alter or rerun frozen benchmark data.
"""
import csv
import json
import os
import sys

# Ensure backend imports work
sys.path.insert(0, os.path.abspath("backend"))

from app.evidence.forensic_timeline_engine import ForensicTimelineEngine

EXP_RUN_ID = "EXP-RUN-8.4.2-TIMELINE"
BENCHMARK_GROUND_TRUTH_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_events.csv"

# Evidence artifacts mapping to actual disk paths
ARTIFACT_PATHS = [
    {
        "id": "b50418ea-53fc-4e76-a790-8c0f827a5c53",
        "file_name": "auth.log",
        "source_path": "03-extracted/var/log/auth.log",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/auth.log"
    },
    {
        "id": "9b66e1b5-b378-43cc-8e96-bc4bf74d12ff",
        "file_name": "syslog",
        "source_path": "03-extracted/var/log/syslog",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/syslog"
    },
    {
        "id": "2e140ba2-5da9-4dfc-ad39-5498ed54aefd",
        "file_name": ".bash_history",
        "source_path": "03-extracted/home/student/.bash_history",
        "file_path": "data/evidence/2e140ba2-5da9-4dfc-ad39-5498ed54aefd_.bash_history"
    },
    {
        "id": "af0fc8f8-151f-4cf0-b8aa-52e915fc454b",
        "file_name": "timeline.csv",
        "source_path": "04-tool-output/timeline.csv",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/04-tool-output/timeline.csv"
    }
]

def load_ground_truth():
    gt_events = []
    with open(BENCHMARK_GROUND_TRUTH_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            gt_events.append(row)
    return gt_events

def run_evaluation():
    print(f"=== ForensiQ Phase 8.4.2 Timeline Reconstruction Evaluation ===")
    print(f"Experimental Run ID: {EXP_RUN_ID}")
    gt_list = load_ground_truth()
    print(f"Ground Truth Events Total: {len(gt_list)}\n")

    # Run ForensicTimelineEngine on artifacts
    recon = ForensicTimelineEngine.reconstruct_from_artifacts(
        evidence_items=ARTIFACT_PATHS,
        case_id="f33a71b9-4ab2-4572-859f-8ac27ff7cd9a",
        investigation_run_id=EXP_RUN_ID,
        default_year=2026
    )

    dated_events = recon["dated_events"]
    undated_events = recon["undated_events"]
    all_reconstructed = dated_events + undated_events

    print(f"Reconstructed Dated Events:   {len(dated_events)}")
    print(f"Reconstructed Undated Events: {len(undated_events)}")
    print(f"Total Events Extracted:       {len(all_reconstructed)}\n")

    # Matching Methodology:
    # An extracted event matches a ground truth event if:
    # 1. source_artifact matches
    # 2. event_type matches
    # 3. Normalized timestamp matches (or for undated .bash_history, sequence number / line number matches)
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

            # Check source match
            src_match = (
                gt_src in ext.source_filename or
                ext.source_filename in gt_src or
                gt_src.endswith(ext.source_filename)
            )
            if not src_match:
                continue

            # Check event type match
            type_match = (ext.event_type == gt_type)

            # Check timestamp or sequence match
            if gt_ts != "UNKNOWN_ORDERED" and gt_ts != "NO_TIMESTAMP_RECORDED":
                time_match = (ext.event_timestamp == gt_ts)
            else:
                # Undated shell command: match command text or line reference
                ext_line = ext.source_line_reference.replace("Line", "").replace("L", "").strip()
                time_match = (ext_line == gt_line or str(ext.metadata.get("sequence_number")) == gt_line)

            if type_match and time_match:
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
                print(f" - {gt['event_id']}: {gt['event_type']} at {gt['timestamp_normalized']} ({gt['source_artifact']})")

    # Persist experimental run results
    out_dir = os.path.join("FORENSIQ_BENCHMARK", "EXPERIMENTAL_RUNS")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"{EXP_RUN_ID}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({
            "run_id": EXP_RUN_ID,
            "target_case": "CASE-2026-UBUNTU-BENCHMARK-003",
            "metrics": {
                "total_ground_truth": len(gt_list),
                "total_reconstructed": len(all_reconstructed),
                "dated_events": len(dated_events),
                "undated_events": len(undated_events),
                "true_positives": true_positives,
                "false_positives": false_positives,
                "false_negatives": false_negatives,
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "baseline_recall": 0.00
            },
            "provenance_enforced": True,
            "timestamp_fabrication_allowed": False
        }, f, indent=2)

    print(f"\nExperimental run saved to: {out_file}")

if __name__ == "__main__":
    run_evaluation()
