#!/usr/bin/env python3
"""
M8C.6F.4 — Isolated Community-1 Safetensors-only speaker diarization worker.

- Runs in backend/venv-diarization-v4 (Python 3.12, CPU-only, 2 threads).
- Safetensors weights + JSON metadata + numeric PLDA (allow_pickle=False).
- Zero torch.load, zero pickle.load, zero remote downloads, zero fallbacks.
- Does NOT force num_speakers by default.
- Does NOT independently diarize separate chunks and concatenate labels.
- Enforces worker-specific max duration (300s) for CPU/RAM safety.
- Never exposes raw speaker embeddings in the worker JSON response.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_WORKER_DIR = str(Path(__file__).resolve().parent)
if _WORKER_DIR not in sys.path:
    sys.path.insert(0, _WORKER_DIR)

import community1_safe_loader as c1_loader
import worker_common as wc

wc.enforce_offline_env()

import argparse
import math
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_DIARIZATION_DURATION_SEC = 300.0  # Conservative CPU/RAM limit on ~8 GiB laptops
DEFAULT_BATCH_SIZE = 2

FORENSIC_LIMITATION_WARNINGS: List[str] = [
    "Pretrained CC-BY-4.0 model (pyannote/speaker-diarization-community-1 @ 3533c8cf8e36); not fine-tuned on ForensiQ domain audio.",
    "Custom AMI ES2004a clip-level evaluation (3 clips, 180s total from 1 meeting — NOT official full-corpus AMI scores): weighted strict DER 16.08% (collar=0.0) and 11.62% (collar=0.25) with overlaps included; speaker count underestimated by 1 in all 3 clips and overlap duration underestimated in 2 clips.",
    "Speaker labels are anonymous, recording-local acoustic identifiers (never personal identities) and require investigator verification. Do not equate SPEAKER_00 across different recordings.",
    "Whisper currently emits 30-second chunk-level timestamps, so precise sentence-to-speaker attribution is not supported.",
]


def _union_duration(intervals: List[Tuple[float, float]]) -> float:
    if not intervals:
        return 0.0
    sorted_iv = sorted((s, e) for s, e in intervals if e > s)
    if not sorted_iv:
        return 0.0
    cur_s, cur_e = sorted_iv[0]
    total = 0.0
    for s, e in sorted_iv[1:]:
        if s <= cur_e:
            if e > cur_e:
                cur_e = e
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return round(total, 6)


def _validate_segments(
    raw_segments: List[Dict[str, Any]],
    duration_sec: float,
    *,
    require_non_overlapping: bool = False,
) -> List[Dict[str, Any]]:
    tol = 0.05  # allow tiny frame-rounding overshoot clamped to duration_sec
    cleaned: List[Dict[str, Any]] = []
    for item in raw_segments:
        speaker = str(item.get("speaker") or "").strip()
        if not speaker:
            raise ValueError("Diarization segment has empty speaker label.")
        start = float(item["start_sec"])
        end = float(item["end_sec"])
        if not (math.isfinite(start) and math.isfinite(end)):
            raise ValueError(f"Non-finite segment timestamps: ({start}, {end})")
        if start < 0.0 or end > duration_sec + tol:
            raise ValueError(
                f"Segment ({start}, {end}) outside recording bounds [0.0, {duration_sec}]"
            )
        end = min(end, duration_sec)
        if start >= end:
            raise ValueError(f"Invalid segment ordering: start_sec={start} >= end_sec={end}")
        cleaned.append(
            {
                "speaker": speaker,
                "start_sec": round(start, 6),
                "end_sec": round(end, 6),
                "duration_sec": round(end - start, 6),
            }
        )
    if require_non_overlapping:
        ordered = sorted(cleaned, key=lambda x: (x["start_sec"], x["end_sec"]))
        for prev, curr in zip(ordered, ordered[1:]):
            if curr["start_sec"] < prev["end_sec"] - 1e-4:
                raise ValueError(
                    f"Exclusive segments overlap: {prev} vs {curr}"
                )
    return cleaned


def _validate_overlaps(raw_overlaps: List[Dict[str, Any]], duration_sec: float) -> List[Dict[str, Any]]:
    tol = 0.05
    cleaned: List[Dict[str, Any]] = []
    for item in raw_overlaps:
        start = float(item["start_sec"])
        end = float(item["end_sec"])
        if not (math.isfinite(start) and math.isfinite(end)):
            raise ValueError(f"Non-finite overlap timestamps: ({start}, {end})")
        if start < 0.0 or end > duration_sec + tol:
            raise ValueError(f"Overlap ({start}, {end}) outside recording bounds [0.0, {duration_sec}]")
        end = min(end, duration_sec)
        if start >= end:
            raise ValueError(f"Invalid overlap ordering: start_sec={start} >= end_sec={end}")
        cleaned.append(
            {
                "start_sec": round(start, 6),
                "end_sec": round(end, 6),
                "duration_sec": round(end - start, 6),
            }
        )
    return cleaned


def _extract_from_pyannote_output(output: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    reg_ann = output.speaker_diarization
    excl_ann = output.exclusive_speaker_diarization

    segments = [
        {"speaker": str(spk), "start_sec": float(t.start), "end_sec": float(t.end)}
        for t, _, spk in reg_ann.itertracks(yield_label=True)
    ]
    exclusive = [
        {"speaker": str(spk), "start_sec": float(t.start), "end_sec": float(t.end)}
        for t, _, spk in excl_ann.itertracks(yield_label=True)
    ]
    overlaps = [
        {"start_sec": float(seg.start), "end_sec": float(seg.end)}
        for seg in reg_ann.get_overlap()
    ]
    return segments, exclusive, overlaps


def _default_pipeline_loader(safe_dir: Path, orig_dir: Path, expected_manifest_sha: Optional[str], batch_size: int, min_off: float):
    # Verify manifest exists & is valid BEFORE importing torch (fast fail-closed)
    c1_loader.verify_and_load_conversion_manifest(safe_dir, expected_manifest_sha)
    import torch

    torch.set_num_threads(2)
    return c1_loader.build_community1_safe_pipeline(
        safe_dir=safe_dir,
        orig_dir=orig_dir,
        expected_manifest_sha256=expected_manifest_sha,
        segmentation_batch_size=batch_size,
        embedding_batch_size=batch_size,
        min_duration_off=min_off,
    )


def _default_run_pipeline(pipeline: Any, mono, sr: int):
    import numpy as np
    import torch

    waveform = torch.from_numpy(np.asarray(mono, dtype=np.float32).reshape(1, -1).copy()).contiguous()
    return pipeline({"waveform": waveform, "sample_rate": int(sr)})


def run_community1_request(
    req: Dict[str, Any],
    *,
    repo_root: Path = wc.REPO_ROOT,
    pipeline_loader: Callable[..., Any] = _default_pipeline_loader,
    pipeline_runner: Callable[..., Any] = _default_run_pipeline,
    output_extractor: Callable[[Any], Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]] = _extract_from_pyannote_output,
    max_duration_sec: float = MAX_DIARIZATION_DURATION_SEC,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    safe_dir = repo_root / "models" / "diarization" / "checkpoints" / "community_1_safe"
    orig_dir = repo_root / "models" / "diarization" / "checkpoints" / "community_1"

    options = req.get("options") or {}
    runtime_cfg = req.get("runtime_config") or {}
    batch_size = int(runtime_cfg.get("batch_size", DEFAULT_BATCH_SIZE))
    min_duration_off = float(options.get("min_duration_off", 0.0))

    # Reject any unsupported forced speaker constraints in options
    for forbidden_opt in ("num_speakers", "min_speakers", "max_speakers"):
        if options.get(forbidden_opt) is not None:
            return wc.build_error_response(
                req,
                "community1",
                "FAILED",
                "INVALID_SPEAKER_CONSTRAINT",
                f"Option '{forbidden_opt}' is not permitted in baseline Community-1 worker contract.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
                model_provenance="pretrained",
            )

    # 1. Pre-inference audio existence & SHA-256 verification
    audio_path = Path(req["audio_path"])
    if not audio_path.is_file():
        return wc.build_error_response(
            req, "community1", "FAILED", "AUDIO_FILE_MISSING", f"Audio missing: {audio_path}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )
    pre_sha = wc.sha256_file(audio_path)
    if pre_sha != req["audio_sha256"].upper():
        return wc.build_error_response(
            req, "community1", "FAILED", "AUDIO_SHA256_MISMATCH",
            f"Pre-inference audio hash mismatch: actual={pre_sha} expected={req['audio_sha256'].upper()}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    # 2. Load audio safely (mono, 16 kHz, finite) & enforce duration resource limit
    try:
        mono, sr, duration_sec = wc.load_audio_mono_16k(audio_path)
    except Exception as exc:
        return wc.build_error_response(
            req, "community1", "FAILED", "INVALID_AUDIO", f"Audio decode/validation failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    if duration_sec > max_duration_sec:
        return wc.build_error_response(
            req,
            "community1",
            "RESOURCE_LIMIT",
            "DURATION_EXCEEDS_WORKER_LIMIT",
            (
                f"Recording duration {duration_sec:.2f}s exceeds validated CPU Community-1 "
                f"worker limit ({max_duration_sec:.0f}s). Cross-chunk concatenation is disabled."
            ),
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    # 3. Load Safetensors-only pipeline (manifest, pinned SHA-256, metadata, PLDA allow_pickle=False)
    try:
        pipeline = pipeline_loader(
            safe_dir,
            orig_dir,
            req.get("expected_checkpoint_manifest_sha256"),
            batch_size,
            min_duration_off,
        )
    except FileNotFoundError as exc:
        return wc.build_error_response(
            req, "community1", "UNAVAILABLE", "CHECKPOINT_ASSET_MISSING", str(exc),
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )
    except Exception as exc:
        msg = str(exc)
        code = "MODEL_INTEGRITY_FAILED" if ("SHA-256" in msg or "manifest" in msg.lower()) else "MODEL_LOAD_FAILED"
        return wc.build_error_response(
            req, "community1", "FAILED", code, msg,
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    # 4. Run full-recording CPU diarization and validate outputs
    try:
        raw_output = pipeline_runner(pipeline, mono, sr)
        raw_segs, raw_excl, raw_overlaps = output_extractor(raw_output)
        segments = _validate_segments(raw_segs, duration_sec, require_non_overlapping=False)
        exclusive_segments = _validate_segments(raw_excl, duration_sec, require_non_overlapping=True)
        overlaps = _validate_overlaps(raw_overlaps, duration_sec)
    except ValueError as exc:
        return wc.build_error_response(
            req, "community1", "FAILED", "INVALID_DIARIZATION_OUTPUT", str(exc),
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )
    except Exception as exc:
        return wc.build_error_response(
            req, "community1", "FAILED", "INFERENCE_FAILED", f"Community-1 inference failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    # 5. Post-inference input audio integrity check
    post_sha = wc.sha256_file(audio_path)
    if post_sha != pre_sha:
        return wc.build_error_response(
            req, "community1", "FAILED", "INPUT_MODIFIED_DURING_EXECUTION",
            f"Input audio SHA-256 changed during execution: {post_sha}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="pretrained",
        )

    speakers = sorted({s["speaker"] for s in segments})
    total_speech_sec = _union_duration([(s["start_sec"], s["end_sec"]) for s in segments])
    total_overlap_sec = _union_duration([(o["start_sec"], o["end_sec"]) for o in overlaps])

    return {
        "schema_version": wc.SCHEMA_VERSION,
        "job_id": req["job_id"],
        "case_id": req["case_id"],
        "evidence_id": req["evidence_id"],
        "worker_type": "community1",
        "input_audio_sha256": pre_sha,
        "status": "COMPLETED",
        "model_provenance": "pretrained",
        "model_revision": c1_loader.PINNED_REVISION,
        "checkpoint_integrity_status": "verified",
        "execution_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "results": {
            "audio_duration_sec": round(duration_sec, 6),
            "speaker_count": len(speakers),
            "anonymous_speakers": speakers,
            "segments": segments,
            "exclusive_segments": exclusive_segments,
            "overlaps": overlaps,
            "total_speech_duration_sec": total_speech_sec,
            "total_overlap_duration_sec": total_overlap_sec,
            "timestamp_precision": "frame_level_pyannote_segmentation",
            "diarization_method": "pyannote_community_1_vbx_safetensors_only",
            "model_id": c1_loader.REPO_ID,
            "model_revision": c1_loader.PINNED_REVISION,
            "max_supported_duration_sec": max_duration_sec,
        },
        "warnings": list(FORENSIC_LIMITATION_WARNINGS),
        "failure_code": None,
        "failure_message": None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated Community-1 Safetensors diarization worker.")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--response", type=Path, required=True)
    args = parser.parse_args()

    req: Optional[Dict[str, Any]] = None
    try:
        req = wc.read_and_validate_request(args.request, "community1")
        resp = run_community1_request(req)
    except Exception as exc:
        resp = wc.build_error_response(req, "community1", "FAILED", "INVALID_REQUEST", str(exc))

    wc.write_response_atomic(args.response, resp)
    return 0 if resp["status"] == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
