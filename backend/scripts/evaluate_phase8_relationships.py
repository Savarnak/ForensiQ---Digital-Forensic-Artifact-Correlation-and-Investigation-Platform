"""
Experimental Evaluation Script for Phase 8.4.3 Forensic Relationship Engine.
Experimental Run Identifier: EXP-RUN-8.4.3-RELATIONSHIPS
Target Case: CASE-2026-UBUNTU-BENCHMARK-003

Evaluates extracted relationships against ground truth (verified_relationships.csv).
Calculates True Positives, False Positives, False Negatives, Precision, Recall, and F1.
Does not alter or rerun frozen benchmark data.
"""
import csv
import json
import os
import sys

# Ensure backend imports work
sys.path.insert(0, os.path.abspath("backend"))

from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine

EXP_RUN_ID = "EXP-RUN-8.4.3-RELATIONSHIPS"
BENCHMARK_GROUND_TRUTH_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_relationships.csv"

# Evidence artifacts mapping to disk paths
ARTIFACT_PATHS = [
    {
        "id": "group-ev",
        "file_name": "group",
        "source_path": "03-extracted/etc/group",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/group"
    },
    {
        "id": "passwd-ev",
        "file_name": "passwd",
        "source_path": "03-extracted/etc/passwd",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/passwd"
    },
    {
        "id": "hosts-ev",
        "file_name": "hosts",
        "source_path": "03-extracted/etc/hosts",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/hosts"
    },
    {
        "id": "auth-ev",
        "file_name": "auth.log",
        "source_path": "03-extracted/var/log/auth.log",
        "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/auth.log"
    },
    {
        "id": "bash-ev",
        "file_name": ".bash_history",
        "source_path": "03-extracted/home/student/.bash_history",
        "file_path": "data/evidence/2e140ba2-5da9-4dfc-ad39-5498ed54aefd_.bash_history"
    }
]

def load_ground_truth():
    gt_rels = []
    with open(BENCHMARK_GROUND_TRUTH_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            gt_rels.append(row)
    return gt_rels

def run_evaluation():
    print(f"=== ForensiQ Phase 8.4.3 Relationship Engine Evaluation ===")
    print(f"Experimental Run ID: {EXP_RUN_ID}")
    gt_list = load_ground_truth()
    print(f"Ground Truth Relationships Total: {len(gt_list)}\n")

    # Run ForensicRelationshipCorrelationEngine on artifacts
    recon = ForensicRelationshipCorrelationEngine.generate_relationships(
        evidence_items=ARTIFACT_PATHS,
        case_id="f33a71b9-4ab2-4572-859f-8ac27ff7cd9a",
        investigation_run_id=EXP_RUN_ID
    )

    extracted_rels = recon["relationships"]
    rejected_rels = recon["rejected_relationships"]

    print(f"Extracted Verified Relationships: {len(extracted_rels)}")
    print(f"Rejected Unverified Attempts:    {len(rejected_rels)}\n")

    # Breakdown by type
    type_counts = {}
    for r in extracted_rels:
        type_counts[r.relationship_type] = type_counts.get(r.relationship_type, 0) + 1

    print("Extracted Relationship Type Breakdown:")
    for t, c in type_counts.items():
        print(f" - {t}: {c}")
    print()

    # Matching Methodology:
    # An extracted relationship matches ground truth if:
    # 1. source_entity matches
    # 2. target_entity matches
    # 3. relationship_type matches
    matched_gt_ids = set()
    matched_extracted_ids = set()

    for gt in gt_list:
        gt_id = gt["relationship_id"]
        gt_src = gt["source_entity"].strip()
        gt_tgt = gt["target_entity"].strip()
        gt_type = gt["relationship_type"].strip()

        for ext in extracted_rels:
            if ext.relationship_id in matched_extracted_ids:
                continue

            if (ext.source_entity.strip() == gt_src and
                ext.target_entity.strip() == gt_tgt and
                ext.relationship_type.strip() == gt_type):
                matched_gt_ids.add(gt_id)
                matched_extracted_ids.add(ext.relationship_id)
                break

    true_positives = len(matched_gt_ids)
    false_negatives = len(gt_list) - true_positives
    false_positives = len(extracted_rels) - len(matched_extracted_ids)

    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("--- BENCHMARK RESULTS ---")
    print(f"True Positives (TP):  {true_positives} / {len(gt_list)}")
    print(f"False Positives (FP): {false_positives}")
    print(f"False Negatives (FN): {false_negatives}")
    print(f"Precision:            {precision * 100:.2f}%")
    print(f"Recall:               {recall * 100:.2f}% (Phase 7 baseline: 0/22, 0.00%)")
    print(f"F1-Score:             {f1 * 100:.2f}%")

    if false_negatives > 0:
        print("\nUnmatched Ground Truth Relationships (FN):")
        for gt in gt_list:
            if gt["relationship_id"] not in matched_gt_ids:
                print(f" - {gt['relationship_id']}: {gt['relationship_type']} ({gt['source_entity']} -> {gt['target_entity']}) in {gt['evidence_source']}")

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
                "total_extracted": len(extracted_rels),
                "true_positives": true_positives,
                "false_positives": false_positives,
                "false_negatives": false_negatives,
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "type_breakdown": type_counts,
                "baseline_recall": 0.00
            },
            "provenance_enforced": True,
            "generic_token_cooccurrence_disabled": True
        }, f, indent=2)

    print(f"\nExperimental run saved to: {out_file}")

if __name__ == "__main__":
    run_evaluation()
