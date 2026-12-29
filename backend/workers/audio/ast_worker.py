#!/usr/bin/env python3
"""
M8C.6F.3 — Isolated AST (fine-tuned 10-class forensic) acoustic event worker.

- Runs in backend/venv-audio (Python 3.12, CPU-only, float32, 2 threads).
- Offline only (local_files_only=True, Safetensors weights only, no fallback).
- Uses sigmoid for multi-label classification (NOT softmax), default threshold 0.35.
- Never forces argmax when no class exceeds threshold.
- Zero FastAPI/Pydantic/DB/S3 imports. Safe under `python -I`.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_WORKER_DIR = str(Path(__file__).resolve().parent)
if _WORKER_DIR not in sys.path:
    sys.path.insert(0, _WORKER_DIR)

import worker_common as wc

wc.enforce_offline_env()

import argparse
import json
import math
import time
from typing import Any, Callable, Dict, List, Optional

EXPECTED_WEIGHT_REL = "models/audio_classification/checkpoints/latest/model.safetensors"
EXPECTED_WEIGHT_SHA256 = "9EF3AF58BF4A25AB5B2386E745D4B545BA2AC210D4CCABDC234D7B5CA3EDC03C"
DEFAULT_THRESHOLD = 0.35
WINDOW_DURATION_SEC = 10.0

EXPECTED_CLASSES = (
    "glass_breaking_pattern",
    "alarm_or_siren_pattern",
    "gunshot_like_impulse",
    "explosion_like_impulse",
    "vehicle_sound",
    "human_shouting_or_screaming",
    "footsteps",
    "background_conversation",
    "environmental_noise",
    "other_or_unclassified_sound",
)


def _validate_label_map(label_map_path: Path) -> Dict[int, str]:
    data = json.loads(label_map_path.read_text(encoding="utf-8"))
    raw_id2label = data.get("id2label")
    if not isinstance(raw_id2label, dict) or len(raw_id2label) != 10:
        raise ValueError("label_map.json must define exactly 10 id2label entries.")
    id2label = {int(k): str(v) for k, v in raw_id2label.items()}
    if set(id2label.values()) != set(EXPECTED_CLASSES):
        raise ValueError(f"Unexpected AST label classes: {sorted(id2label.values())}")
    return id2label


def _default_load_ast(model_dir: Path):
    import torch
    from transformers import ASTFeatureExtractor, AutoModelForAudioClassification

    torch.set_num_threads(2)
    extractor = ASTFeatureExtractor.from_pretrained(str(model_dir), local_files_only=True)
    model = AutoModelForAudioClassification.from_pretrained(
        str(model_dir),
        local_files_only=True,
        dtype=torch.float32,
        use_safetensors=True,
    )
    model.eval()
    return extractor, model


def _default_predict_window(extractor, model, window_audio, sr: int) -> List[float]:
    import torch

    inputs = extractor(window_audio, sampling_rate=sr, return_tensors="pt")
    with torch.inference_mode():
        logits = model(**inputs).logits
        probs = torch.sigmoid(logits)[0].cpu().tolist()
    return [float(p) for p in probs]


def run_ast_request(
    req: Dict[str, Any],
    *,
    repo_root: Path = wc.REPO_ROOT,
    model_loader: Callable[[Path], Any] = _default_load_ast,
    window_predictor: Callable[..., List[float]] = _default_predict_window,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    warnings: List[str] = [
        "ESC-50 400-sample test split benchmark (macro F1 0.7958, micro F1 0.9282); gunshot_like_impulse had zero reference support and class imbalance applies.",
        "Window-level sigmoid scores are uncalibrated investigative indicators requiring human verification, not exact event onsets/offsets or proof of criminal activity.",
    ]

    model_dir = repo_root / "models" / "audio_classification" / "checkpoints" / "latest"
    manifest_path = repo_root / "models" / "audio_classification" / "config" / "checkpoint_manifest.json"
    label_map_path = model_dir / "label_map.json"

    # 1. Validate threshold
    options = req.get("options") or {}
    raw_thr = options.get("threshold", DEFAULT_THRESHOLD)
    try:
        threshold = float(raw_thr)
        if not math.isfinite(threshold) or threshold < 0.0 or threshold > 1.0:
            raise ValueError("threshold must be finite and within [0.0, 1.0].")
    except (TypeError, ValueError) as exc:
        return wc.build_error_response(
            req, "ast", "FAILED", "INVALID_THRESHOLD", str(exc),
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 2. Verify manifest and all model asset hashes before loading
    manifest, m_code, m_msg = wc.verify_manifest_and_assets(
        manifest_path,
        req.get("expected_checkpoint_manifest_sha256"),
        repo_root,
        EXPECTED_WEIGHT_REL,
        EXPECTED_WEIGHT_SHA256,
    )
    if m_code is not None:
        return wc.build_error_response(
            req, "ast", "UNAVAILABLE" if "MISSING" in m_code else "FAILED", m_code, m_msg or "Manifest check failed.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 3. Validate label map (all 10 forensic categories)
    try:
        id2label = _validate_label_map(label_map_path)
    except Exception as exc:
        return wc.build_error_response(
            req, "ast", "FAILED", "INVALID_LABEL_MAP", str(exc),
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 4. Verify input audio SHA-256 pre-inference
    audio_path = Path(req["audio_path"])
    if not audio_path.is_file():
        return wc.build_error_response(
            req, "ast", "FAILED", "AUDIO_FILE_MISSING", f"Audio missing: {audio_path}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )
    pre_sha = wc.sha256_file(audio_path)
    if pre_sha != req["audio_sha256"].upper():
        return wc.build_error_response(
            req, "ast", "FAILED", "AUDIO_SHA256_MISMATCH",
            f"Pre-inference audio hash mismatch: actual={pre_sha} expected={req['audio_sha256'].upper()}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 5. Load audio safely (mono, 16 kHz, finite)
    try:
        mono, sr, duration_sec = wc.load_audio_mono_16k(audio_path)
    except Exception as exc:
        return wc.build_error_response(
            req, "ast", "FAILED", "INVALID_AUDIO", f"Audio decode/validation failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 6. Load model offline (Safetensors only) and run bounded window-based sigmoid inference
    try:
        extractor, model = model_loader(model_dir)
        spans = wc.chunk_indices(len(mono), sr, chunk_sec=WINDOW_DURATION_SEC)
        max_scores: Dict[int, float] = {cid: 0.0 for cid in id2label}
        windows: List[Dict[str, Any]] = []
        for w_idx, (s_idx, e_idx) in enumerate(spans):
            probs = window_predictor(extractor, model, mono[s_idx:e_idx], sr)
            if len(probs) != len(id2label):
                raise RuntimeError(f"Expected {len(id2label)} AST outputs, got {len(probs)}")
            win_scores: Dict[str, float] = {}
            win_detected: List[Dict[str, Any]] = []
            for cid, p in enumerate(probs):
                score = round(float(p), 6)
                label = id2label[cid]
                win_scores[label] = score
                if float(p) > max_scores[cid]:
                    max_scores[cid] = float(p)
                if float(p) >= threshold:
                    win_detected.append({"label": label, "score": score, "class_id": cid})
            win_detected.sort(key=lambda item: item["score"], reverse=True)
            windows.append(
                {
                    "window_index": w_idx,
                    "start_sec": round(s_idx / float(sr), 6),
                    "end_sec": round(e_idx / float(sr), 6),
                    "scores": win_scores,
                    "detected_events": win_detected,
                    "threshold": threshold,
                }
            )
    except Exception as exc:
        return wc.build_error_response(
            req, "ast", "FAILED", "INFERENCE_FAILED", f"AST inference failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="fine_tuned",
        )

    # 7. Post-inference input audio integrity check
    post_sha = wc.sha256_file(audio_path)
    if post_sha != pre_sha:
        return wc.build_error_response(
            req, "ast", "FAILED", "INPUT_MODIFIED_DURING_EXECUTION",
            f"Input audio SHA-256 changed during execution: {post_sha}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # Only emit events strictly >= threshold (never force argmax)
    events = [
        {
            "label": id2label[cid],
            "score": round(score, 6),
            "class_id": cid,
        }
        for cid, score in sorted(max_scores.items(), key=lambda kv: kv[1], reverse=True)
        if score >= threshold
    ]

    if len(spans) > 1:
        warnings.append(f"Audio duration ({duration_sec:.2f}s) evaluated across {len(spans)} sequential 10s windows (max score per class retained).")

    return {
        "schema_version": wc.SCHEMA_VERSION,
        "job_id": req["job_id"],
        "case_id": req["case_id"],
        "evidence_id": req["evidence_id"],
        "worker_type": "ast",
        "input_audio_sha256": pre_sha,
        "status": "COMPLETED",
        "model_provenance": "fine_tuned",
        "model_revision": EXPECTED_WEIGHT_SHA256[:12],
        "checkpoint_integrity_status": "verified",
        "execution_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "results": {
            "threshold": threshold,
            "audio_duration_sec": round(duration_sec, 6),
            "window_duration_sec": WINDOW_DURATION_SEC,
            "timestamp_precision": "analysis_window_10s",
            "events": events,
            "windows": windows,
        },
        "warnings": warnings,
        "failure_code": None,
        "failure_message": None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated AST forensic event worker.")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--response", type=Path, required=True)
    args = parser.parse_args()

    req: Optional[Dict[str, Any]] = None
    try:
        req = wc.read_and_validate_request(args.request, "ast")
        resp = run_ast_request(req)
    except Exception as exc:
        resp = wc.build_error_response(req, "ast", "FAILED", "INVALID_REQUEST", str(exc))

    wc.write_response_atomic(args.response, resp)
    return 0 if resp["status"] == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
