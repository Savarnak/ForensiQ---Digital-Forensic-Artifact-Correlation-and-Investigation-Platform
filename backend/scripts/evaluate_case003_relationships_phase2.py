"""
Phase 2 Experimental Evaluation Script for CASE-2026-UBUNTU-BENCHMARK-003 Relationship & Entity Correlation.
Experimental Run Identifier: EXP-RUN-CASE003-RELATIONSHIPS-002

Does NOT overwrite frozen Phase 7 benchmark files or EXP-RUN-8.4.3-RELATIONSHIPS.json.
Evaluates:
1. Canonical Entity Extraction against FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_entities.csv (41 entities).
2. Core Typed Relationship Extraction against verified_relationships.csv (22 relationships).
3. Extended Linux Artifact Coverage (passwd home dirs, resolv.conf DNS, dpkg packages, file-list.txt filesystem, syslog daemon/USB host observations).
4. Negative Rejection Checks against REVIEWED/rejected_records.csv (REL-0023, REL-0024) and insufficient_evidence_records.csv (REL-0025).
5. Provenance completeness (artifact path, line reference, classification, qualitative confidence_level).
"""
import asyncio
import csv
import json
import os
import sys

sys.path.insert(0, os.path.abspath("backend"))

from app.correlation.forensic_relationship_engine import ForensicRelationshipCorrelationEngine
from app.agents.investigation_agents import EntityExtractionAgent, CorrelationAgent
from app.orchestrator.state import CaseState

EXP_RUN_ID = "EXP-RUN-CASE003-RELATIONSHIPS-002"
CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
GT_REL_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_relationships.csv"
GT_ENT_CSV = "FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/verified_entities.csv"


def load_case003_artifacts():
    artifacts = [
        {"id": "group-ev", "file_name": "group", "source_path": "03-extracted/etc/group", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/group"},
        {"id": "passwd-ev", "file_name": "passwd", "source_path": "03-extracted/etc/passwd", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/passwd"},
        {"id": "hosts-ev", "file_name": "hosts", "source_path": "03-extracted/etc/hosts", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/hosts"},
        {"id": "resolv-ev", "file_name": "resolv.conf", "source_path": "03-extracted/etc/resolv.conf", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/etc/resolv.conf"},
        {"id": "auth-ev", "file_name": "auth.log", "source_path": "03-extracted/var/log/auth.log", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/auth.log"},
        {"id": "syslog-ev", "file_name": "syslog", "source_path": "03-extracted/var/log/syslog", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/log/syslog"},
        {"id": "status-ev", "file_name": "status", "source_path": "03-extracted/var/lib/dpkg/status", "file_path": "FORENSIQ_BENCHMARK/CASE-003/EVIDENCE/03-extracted/var/lib/dpkg/status"},
        {"id": "bash-ev", "file_name": ".bash_history", "source_path": "03-extracted/home/student/.bash_history", "file_path": "data/evidence/2e140ba2-5da9-4dfc-ad39-5498ed54aefd_.bash_history"},
        {"id": "fls-ev", "file_name": "file-list.txt", "source_path": "04-tool-output/file-list.txt", "file_path": "data/evidence/89ef7742-6e7e-4a72-9daf-7d1c317abd50_file-list.txt"},
    ]
    # Keep only paths that exist on disk
    return [a for a in artifacts if os.path.exists(a["file_path"])]


async def run_evaluation():
    evidence_items = load_case003_artifacts()
    with open(GT_ENT_CSV, "r", encoding="utf-8") as f:
        gt_entities = list(csv.DictReader(f))
    with open(GT_REL_CSV, "r", encoding="utf-8") as f:
        gt_rels = list(csv.DictReader(f))

    # 1. Core 22 Benchmark Relationship Evaluation (include_extended=False)
    core_res = ForensicRelationshipCorrelationEngine.generate_relationships(
        evidence_items=evidence_items,
        case_id=CASE_003_ID,
        investigation_run_id=EXP_RUN_ID,
        include_extended=False,
    )
    core_rels = core_res["relationships"]

    matched_core_gt = set()
    matched_core_ext = set()
    for gt in gt_rels:
        for ext in core_rels:
            if ext.relationship_id in matched_core_ext:
                continue
            if (
                ext.source_entity.strip() == gt["source_entity"].strip()
                and ext.target_entity.strip() == gt["target_entity"].strip()
                and ext.relationship_type.strip() == gt["relationship_type"].strip()
            ):
                matched_core_gt.add(gt["relationship_id"])
                matched_core_ext.add(ext.relationship_id)
                break

    core_tp = len(matched_core_gt)
    core_fn = len(gt_rels) - core_tp
    core_fp = len(core_rels) - len(matched_core_ext)
    core_p = core_tp / (core_tp + core_fp) if (core_tp + core_fp) else 0.0
    core_r = core_tp / (core_tp + core_fn) if (core_tp + core_fn) else 0.0
    core_f1 = (2 * core_p * core_r / (core_p + core_r)) if (core_p + core_r) else 0.0

    # 2. Full Agentic End-to-End State Check (EntityExtractionAgent -> CorrelationAgent, include_extended=True)
    state = CaseState(
        case_id=CASE_003_ID,
        case_number="CASE-2026-UBUNTU-BENCHMARK-003",
        investigation_goal="Correlate entities and forensic relationships across Ubuntu Linux artifacts",
        evidence_items=evidence_items,
    )
    state = await EntityExtractionAgent.extract_and_resolve(state)
    state = await CorrelationAgent.correlate(state)

    ext_nodes = state.knowledge_graph_nodes
    ext_edges = state.knowledge_graph_edges
    ext_node_ids = {str(n["id"]) for n in ext_nodes}

    gt_ent_matched = sum(1 for g in gt_entities if g["entity_name"].strip() in ext_node_ids)
    ext_gt_matched = sum(
        1 for gt in gt_rels
        if any(
            e["source"] == gt["source_entity"].strip()
            and e["target"] == gt["target_entity"].strip()
            and e["relationship_type"] == gt["relationship_type"].strip()
            for e in ext_edges
        )
    )

    # 3. Provenance & Negative Guard Verification
    all_have_provenance = all(
        bool(e.get("evidence_source")) and bool(e.get("source_artifact")) and bool(e.get("source_line_reference"))
        for e in ext_edges
    )
    all_endpoints_exist = all(
        e["source"] in ext_node_ids and e["target"] in ext_node_ids
        for e in ext_edges
    )
    rejected_patterns_absent = not any(
        (e["source"] == "ls -la" and e["target"] == "/usr/bin/ls")
        or ("usb" in e["source"].lower() and e["target"] == "student")
        or (e["source"] == "sshd[1244]" and e["target"] == "127.0.0.1")
        for e in ext_edges
    )

    type_breakdown = {}
    classification_breakdown = {}
    for e in ext_edges:
        rt = e["relationship_type"]
        cl = e["classification"]
        type_breakdown[rt] = type_breakdown.get(rt, 0) + 1
        classification_breakdown[cl] = classification_breakdown.get(cl, 0) + 1

    out_dir = os.path.join("FORENSIQ_BENCHMARK", "EXPERIMENTAL_RUNS")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"{EXP_RUN_ID}.json")
    report = {
        "run_id": EXP_RUN_ID,
        "target_case": "CASE-2026-UBUNTU-BENCHMARK-003",
        "artifacts_evaluated": len(evidence_items),
        "entity_metrics": {
            "reviewed_ground_truth_entities": len(gt_entities),
            "matched_reviewed_entities": gt_ent_matched,
            "reviewed_entity_recall": gt_ent_matched / len(gt_entities) if gt_entities else 0.0,
            "total_canonical_entities": len(ext_nodes),
        },
        "core_relationship_metrics": {
            "reviewed_ground_truth_relationships": len(gt_rels),
            "total_core_extracted": len(core_rels),
            "true_positives": core_tp,
            "false_positives": core_fp,
            "false_negatives": core_fn,
            "precision": core_p,
            "recall": core_r,
            "f1_score": core_f1,
        },
        "extended_pipeline_metrics": {
            "total_relationships_extracted": len(ext_edges),
            "reviewed_ground_truth_recall": ext_gt_matched / len(gt_rels) if gt_rels else 0.0,
            "classification_breakdown": classification_breakdown,
            "type_breakdown": type_breakdown,
            "all_edges_have_provenance": all_have_provenance,
            "all_endpoints_resolved": all_endpoints_exist,
            "rejected_patterns_excluded": rejected_patterns_absent,
        },
    }
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print(f"Saved evaluation run to: {out_file}")


if __name__ == "__main__":
    asyncio.run(run_evaluation())
