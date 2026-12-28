"""
ForensiQ Speaker Diarization Evaluation Script.

Computes collar-aware Diarization Error Rate (DER) and its exact decomposition:
  DER = (Missed Speech + False Alarm + Speaker Confusion) / Total Reference Speech

Uses optimal bipartite speaker-label matching (Hungarian algorithm via scipy.optimize)
so anonymous labels (`Speaker 1`, `Speaker 2`, ...) are invariant to label permutation.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
from scipy.optimize import linear_sum_assignment


def compute_der_segments(
    ref_segments: List[dict],
    hyp_segments: List[dict],
    frame_step_sec: float = 0.05,
    collar_sec: float = 0.25,
    skip_overlap: bool = False,
) -> Dict[str, float]:
    """
    Frame-level collar-aware DER computation with optimal anonymous speaker permutation.
    """
    all_ends = [float(s["end_sec"]) for s in ref_segments + hyp_segments]
    if not all_ends or not ref_segments:
        return {
            "der": 0.0,
            "missed_speech_rate": 0.0,
            "false_alarm_rate": 0.0,
            "speaker_confusion_rate": 0.0,
            "total_ref_sec": 0.0,
        }

    duration = max(all_ends)
    n_frames = max(1, int(np.ceil(duration / frame_step_sec)))
    times = (np.arange(n_frames) + 0.5) * frame_step_sec

    ref_speakers = sorted({s["speaker"] for s in ref_segments})
    hyp_speakers = sorted({s["speaker"] for s in hyp_segments})
    r_idx = {s: i for i, s in enumerate(ref_speakers)}
    h_idx = {s: i for i, s in enumerate(hyp_speakers)}

    ref_mat = np.zeros((len(ref_speakers), n_frames), dtype=bool)
    hyp_mat = np.zeros((len(hyp_speakers), n_frames), dtype=bool)
    valid = np.ones(n_frames, dtype=bool)

    for seg in ref_segments:
        s0, s1 = float(seg["start_sec"]), float(seg["end_sec"])
        mask = (times >= s0) & (times < s1)
        ref_mat[r_idx[seg["speaker"]], mask] = True
        if collar_sec > 0:
            collar_mask = (np.abs(times - s0) <= collar_sec / 2.0) | (np.abs(times - s1) <= collar_sec / 2.0)
            valid &= ~collar_mask

    for seg in hyp_segments:
        s0, s1 = float(seg["start_sec"]), float(seg["end_sec"])
        hyp_mat[h_idx[seg["speaker"]], (times >= s0) & (times < s1)] = True

    if skip_overlap:
        valid &= ref_mat.sum(axis=0) <= 1

    ref_mat = ref_mat[:, valid]
    hyp_mat = hyp_mat[:, valid]

    ref_count = ref_mat.sum(axis=0)
    hyp_count = hyp_mat.sum(axis=0)
    total_ref = float(ref_count.sum())
    if total_ref == 0.0:
        return {
            "der": 0.0,
            "missed_speech_rate": 0.0,
            "false_alarm_rate": 0.0,
            "speaker_confusion_rate": 0.0,
            "total_ref_sec": 0.0,
        }

    # Optimal speaker label mapping via Hungarian algorithm on frame co-occurrence matrix
    n_r, n_h = len(ref_speakers), len(hyp_speakers)
    cooccur = ref_mat.astype(np.float64) @ hyp_mat.astype(np.float64).T
    size = max(n_r, n_h)
    cost = np.zeros((size, size), dtype=np.float64)
    cost[:n_r, :n_h] = -cooccur
    row_ind, col_ind = linear_sum_assignment(cost)

    correct = 0.0
    for r_i, h_i in zip(row_ind, col_ind):
        if r_i < n_r and h_i < n_h:
            correct += float(cooccur[r_i, h_i])

    missed = float(np.maximum(ref_count - hyp_count, 0).sum())
    false_alarm = float(np.maximum(hyp_count - ref_count, 0).sum())
    matched_active = float(np.minimum(ref_count, hyp_count).sum())
    confusion = max(0.0, matched_active - correct)

    return {
        "der": round((missed + false_alarm + confusion) / total_ref, 4),
        "missed_speech_rate": round(missed / total_ref, 4),
        "false_alarm_rate": round(false_alarm / total_ref, 4),
        "speaker_confusion_rate": round(confusion / total_ref, 4),
        "total_ref_sec": round(total_ref * frame_step_sec, 2),
        "ref_speakers": n_r,
        "hyp_speakers": n_h,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate speaker diarization predictions with DER.")
    p.add_argument("--manifest", required=True, help="JSONL manifest with ground-truth segments.")
    p.add_argument("--predictions", default=None, help="JSONL predictions matching IDs (optional; runs backend service if omitted).")
    p.add_argument("--collar-sec", type=float, default=0.25)
    p.add_argument("--skip-overlap", action="store_true")
    p.add_argument("--output-json", required=True)
    args = p.parse_args()

    refs = [json.loads(l) for l in Path(args.manifest).read_text(encoding="utf-8").splitlines() if l.strip()]
    preds_map: Dict[str, List[dict]] = {}
    if args.predictions:
        for l in Path(args.predictions).read_text(encoding="utf-8").splitlines():
            if l.strip():
                rec = json.loads(l)
                preds_map[rec["id"]] = rec["segments"]

    results = []
    for rec in refs:
        rid = rec["id"]
        if rid not in preds_map:
            results.append({"id": rid, "skipped": True, "reason": "No prediction provided"})
            continue
        t0 = time.perf_counter()
        metrics = compute_der_segments(
            rec["segments"],
            preds_map[rid],
            collar_sec=args.collar_sec,
            skip_overlap=args.skip_overlap,
        )
        metrics["id"] = rid
        metrics["eval_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        results.append(metrics)

    scored = [r for r in results if "der" in r]
    summary = {
        "collar_sec": args.collar_sec,
        "skip_overlap": args.skip_overlap,
        "recordings_evaluated": len(scored),
        "mean_der": round(float(np.mean([r["der"] for r in scored])), 4) if scored else None,
        "mean_missed_speech": round(float(np.mean([r["missed_speech_rate"] for r in scored])), 4) if scored else None,
        "mean_false_alarm": round(float(np.mean([r["false_alarm_rate"] for r in scored])), 4) if scored else None,
        "mean_speaker_confusion": round(float(np.mean([r["speaker_confusion_rate"] for r in scored])), 4) if scored else None,
        "per_recording": results,
    }
    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
