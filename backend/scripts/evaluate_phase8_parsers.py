"""
Experimental Evaluation Script for Phase 8.4.1 Linux Forensic Parsers.
Experimental Run Identifier: EXP-RUN-8.4.1-LINUX-PARSERS
Target Case: CASE-2026-UBUNTU-BENCHMARK-003

Evaluates entity extraction against reviewed ground truth (verified_entities.csv).
Calculates True Positives, False Positives, False Negatives, Precision, Recall, and F1.
Does not alter or rerun frozen benchmark data.
"""
import csv
import json
import os
import sys

# Ensure backend imports work
sys.path.insert(0, os.path.abspath("backend"))

from app.parsers.linux.manager import LinuxArtifactParserManager

EXP_RUN_ID = "EXP-RUN-8.4.1-LINUX-PARSERS"
BENCHMARK_GROUND_TRUTH_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_entities.csv"

# Map artifacts to their actual paths in the benchmark dataset
ARTIFACT_PATHS = {
    "03-extracted/etc/passwd": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/passwd",
    "03-extracted/etc/group": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/group",
    "03-extracted/etc/hosts": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/hosts",
    "03-extracted/etc/resolv.conf": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/resolv.conf",
    "03-extracted/var/lib/dpkg/status": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/lib/dpkg/status",
    "03-extracted/var/log/auth.log": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/auth.log",
    "03-extracted/var/log/syslog": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/syslog",
    "03-extracted/home/student/.bash_history": "data/evidence/2e140ba2-5da9-4dfc-ad39-5498ed54aefd_.bash_history",
}

def load_ground_truth():
    gt_entities = []
    with open(BENCHMARK_GROUND_TRUTH_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            gt_entities.append(row)
    return gt_entities

def run_evaluation():
    manager = LinuxArtifactParserManager()
    gt_list = load_ground_truth()

    print(f"=== ForensiQ Phase 8.4.1 Structured Linux Parsers Evaluation ===")
    print(f"Experimental Run ID: {EXP_RUN_ID}")
    print(f"Ground Truth Entities Total: {len(gt_list)}\n")

    # Run parsers on all relevant artifacts
    parsed_observations = []
    all_extracted_entities = []

    for art_key, file_path in ARTIFACT_PATHS.items():
        if not os.path.exists(file_path):
            print(f"WARNING: File not found: {file_path}")
            continue

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        file_name = os.path.basename(file_path)
        records = manager.parse_artifact(
            content=content,
            evidence_id=f"EV-{art_key}",
            file_name=file_name,
            source_path=art_key
        )
        parsed_observations.extend(records)

        # Standardize extracted entities for matching
        for r in records:
            e_type = r.get("entity_type")
            prov = r.get("provenance", {})

            if e_type == "USER":
                all_extracted_entities.append({
                    "name": r.get("username"),
                    "type": "USER_ACCOUNT",
                    "source": art_key,
                    "line": prov.get("line_reference"),
                    "norm": f"uid:{r.get('uid')}",
                    "details": r
                })
            elif e_type == "GROUP":
                all_extracted_entities.append({
                    "name": r.get("group_name"),
                    "type": "USER_GROUP",
                    "source": art_key,
                    "line": prov.get("line_reference"),
                    "norm": f"gid:{r.get('gid')}",
                    "details": r
                })
            elif e_type == "IP_ADDRESS":
                ip = r.get("ip_address")
                all_extracted_entities.append({
                    "name": ip,
                    "type": "IP_ADDRESS",
                    "source": art_key,
                    "line": prov.get("line_reference"),
                    "norm": ip,
                    "details": r
                })
                # If hosts parser, also hostnames
                for h in r.get("hostnames", []):
                    all_extracted_entities.append({
                        "name": h,
                        "type": "HOSTNAME",
                        "source": art_key,
                        "line": prov.get("line_reference"),
                        "norm": h,
                        "details": r
                    })
            elif e_type == "COMMAND":
                cmd = r.get("command")
                all_extracted_entities.append({
                    "name": cmd,
                    "type": "SHELL_COMMAND",
                    "source": art_key,
                    "line": prov.get("line_reference"),
                    "norm": cmd.split()[0] if cmd else "",
                    "details": r
                })
            elif e_type == "PACKAGE":
                pkg = r.get("package_name")
                all_extracted_entities.append({
                    "name": pkg,
                    "type": "SOFTWARE_PACKAGE",
                    "source": art_key,
                    "line": prov.get("line_reference"),
                    "norm": f"{pkg}:{r.get('version')}",
                    "details": r
                })
            elif e_type == "AUTHENTICATION_RECORD":
                # auth.log events can yield hostname, users, and commands
                h = r.get("hostname")
                if h:
                    all_extracted_entities.append({
                        "name": h,
                        "type": "HOSTNAME",
                        "source": art_key,
                        "line": prov.get("line_reference"),
                        "norm": h,
                        "details": r
                    })
                u = r.get("username")
                if u:
                    all_extracted_entities.append({
                        "name": u,
                        "type": "USER_ACCOUNT",
                        "source": art_key,
                        "line": prov.get("line_reference"),
                        "norm": f"user:{u}",
                        "details": r
                    })
                cmd = r.get("command")
                if cmd:
                    all_extracted_entities.append({
                        "name": cmd,
                        "type": "SHELL_COMMAND",
                        "source": art_key,
                        "line": prov.get("line_reference"),
                        "norm": cmd,
                        "details": r
                    })

    print(f"Total Raw Records Parsed: {len(parsed_observations)}")
    print(f"Total Structured Entities Extracted: {len(all_extracted_entities)}\n")

    # Filter GT for categories covered by these Linux artifact parsers
    # (Excludes DIRECTORY and FILE_ARTIFACT which are filesystem metadata entities)
    PARSABLE_CATEGORIES = {
        "USER_ACCOUNT",
        "USER_GROUP",
        "HOSTNAME",
        "IP_ADDRESS",
        "SHELL_COMMAND",
        "SOFTWARE_PACKAGE"
    }

    gt_in_scope = [g for g in gt_list if g["category"] in PARSABLE_CATEGORIES]
    print(f"Target Ground Truth Entities In Scope: {len(gt_in_scope)}")

    # Deduplicate extracted entities by (name, type, source)
    unique_extracted = {}
    for e in all_extracted_entities:
        key = (e["name"], e["type"], e["source"])
        if key not in unique_extracted:
            unique_extracted[key] = e

    extracted_list = list(unique_extracted.values())

    # Matching logic against Ground Truth
    matched_gt_ids = set()
    matched_extracted_keys = set()

    for gt in gt_in_scope:
        gt_name = gt["entity_name"].strip()
        gt_cat = gt["category"].strip()
        gt_src = gt["source_artifact"].strip()

        for ext in extracted_list:
            ext_key = (ext["name"], ext["type"], ext["source"])
            if ext_key in matched_extracted_keys:
                continue

            # Check match: name and category must match
            if ext["name"] == gt_name and ext["type"] == gt_cat:
                matched_gt_ids.add(gt["entity_id"])
                matched_extracted_keys.add(ext_key)
                break

    true_positives = len(matched_gt_ids)
    false_negatives = len(gt_in_scope) - true_positives
    false_positives = len(extracted_list) - len(matched_extracted_keys)

    precision = true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
    recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("--- BENCHMARK RESULTS ---")
    print(f"True Positives (TP):  {true_positives} / {len(gt_in_scope)}")
    print(f"False Positives (FP): {false_positives}")
    print(f"False Negatives (FN): {false_negatives}")
    print(f"Precision:            {precision * 100:.2f}% (Phase 7 baseline: 16.90%)")
    print(f"Recall:               {recall * 100:.2f}% (Phase 7 baseline: 29.27%)")
    print(f"F1-Score:             {f1 * 100:.2f}%")

    if false_negatives > 0:
        print("\nUnmatched Ground Truth Entities (FN):")
        for gt in gt_in_scope:
            if gt["entity_id"] not in matched_gt_ids:
                print(f" - {gt['entity_id']}: {gt['entity_name']} ({gt['category']}) in {gt['source_artifact']}")

    # Save experimental run results
    out_dir = os.path.join("FORENSIQ_BENCHMARK", "EXPERIMENTAL_RUNS")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"{EXP_RUN_ID}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({
            "run_id": EXP_RUN_ID,
            "target_case": "CASE-2026-UBUNTU-BENCHMARK-003",
            "metrics": {
                "in_scope_ground_truth": len(gt_in_scope),
                "total_ground_truth": len(gt_list),
                "extracted_count": len(extracted_list),
                "true_positives": true_positives,
                "false_positives": false_positives,
                "false_negatives": false_negatives,
                "precision": precision,
                "recall": recall,
                "f1_score": f1,
                "baseline_precision": 0.1690,
                "baseline_recall": 0.2927
            },
            "provenance_enforced": True,
            "timestamp_fabrication_allowed": False
        }, f, indent=2)

    print(f"\nExperimental run saved to: {out_file}")

if __name__ == "__main__":
    run_evaluation()
