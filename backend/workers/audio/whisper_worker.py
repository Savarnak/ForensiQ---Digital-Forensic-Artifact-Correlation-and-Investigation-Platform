#!/usr/bin/env python3
"""
M8C.6F.3 — Isolated Whisper Small (fine-tuned merged LoRA) transcription worker.

- Runs in backend/venv-audio (Python 3.12, CPU-only, float32, 2 threads).
- Offline only (local_files_only=True, Safetensors weights only, no fallback).
- Zero FastAPI/Pydantic/DB/S3 imports. Safe under `python -I`.
- Supports >30s recordings via sequential 30s chunking with recording-relative
  chunk-level timestamps (does NOT fabricate word-level timestamps or
  uncalibrated forensic confidence probabilities).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Safe under `python -I` (isolated mode excludes script dir from sys.path)
_WORKER_DIR = str(Path(__file__).resolve().parent)
if _WORKER_DIR not in sys.path:
    sys.path.insert(0, _WORKER_DIR)

import worker_common as wc

wc.enforce_offline_env()

import argparse
import time
from typing import Any, Callable, Dict, List, Optional

EXPECTED_WEIGHT_REL = "models/asr/checkpoints/latest/model.safetensors"
EXPECTED_WEIGHT_SHA256 = "B5FFEBB587B62C1E2F1C9994C71049960F5618D632C70DD9A128EF4EF2E25497"
ALLOWED_LANGUAGE_HINTS = frozenset({"en", "hi", "ta", "en_us", "hi_in", "ta_in"})
CHUNK_DURATION_SEC = 30.0
MAX_NEW_TOKENS_PER_CHUNK = 256


def _normalize_language_hint(hint: Optional[str]) -> Optional[str]:
    if hint is None:
        return None
    cleaned = str(hint).strip().lower()
    if not cleaned:
        return None
    if cleaned not in ALLOWED_LANGUAGE_HINTS:
        raise ValueError(
            f"Unsupported language_hint {hint!r}. Allowed: {sorted(ALLOWED_LANGUAGE_HINTS)}"
        )
    return cleaned.split("_")[0]


def _default_load_whisper(model_dir: Path, tokenizer_dir: Path):
    import torch
    from transformers import WhisperForConditionalGeneration, WhisperProcessor

    torch.set_num_threads(2)
    processor = WhisperProcessor.from_pretrained(str(tokenizer_dir), local_files_only=True)
    model = WhisperForConditionalGeneration.from_pretrained(
        str(model_dir),
        local_files_only=True,
        dtype=torch.float32,
        use_safetensors=True,
    )
    model.eval()
    return processor, model


def _default_transcribe_chunk(processor, model, chunk_audio, sr: int, language: Optional[str]) -> str:
    import torch

    inputs = processor(
        chunk_audio,
        sampling_rate=sr,
        return_tensors="pt",
        return_attention_mask=True,
    )
    gen_kwargs: Dict[str, Any] = {
        "task": "transcribe",
        "max_new_tokens": MAX_NEW_TOKENS_PER_CHUNK,
    }
    if language:
        gen_kwargs["language"] = language
    with torch.inference_mode():
        pred_ids = model.generate(inputs.input_features, **gen_kwargs)
    return processor.batch_decode(pred_ids, skip_special_tokens=True)[0].strip()


def run_whisper_request(
    req: Dict[str, Any],
    *,
    repo_root: Path = wc.REPO_ROOT,
    model_loader: Callable[[Path, Path], Any] = _default_load_whisper,
    chunk_transcriber: Callable[..., str] = _default_transcribe_chunk,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    warnings: List[str] = [
        "Teammate-reported Whisper WER has not been independently reproduced; verify Tamil transcriptions manually.",
        "Chunk-level timestamps only; word-level timestamps and calibrated forensic probabilities are not produced.",
    ]

    model_dir = repo_root / "models" / "asr" / "checkpoints" / "latest"
    tokenizer_dir = repo_root / "models" / "asr" / "tokenizer"
    manifest_path = repo_root / "models" / "asr" / "config" / "checkpoint_manifest.json"

    # 1. Validate language hint
    options = req.get("options") or {}
    try:
        lang = _normalize_language_hint(options.get("language_hint"))
    except ValueError as exc:
        return wc.build_error_response(
            req, "whisper", "FAILED", "INVALID_LANGUAGE_HINT", str(exc),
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
            req, "whisper", "UNAVAILABLE" if "MISSING" in m_code else "FAILED", m_code, m_msg or "Manifest check failed.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 3. Verify input audio SHA-256 pre-inference
    audio_path = Path(req["audio_path"])
    if not audio_path.is_file():
        return wc.build_error_response(
            req, "whisper", "FAILED", "AUDIO_FILE_MISSING", f"Audio missing: {audio_path}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )
    pre_sha = wc.sha256_file(audio_path)
    if pre_sha != req["audio_sha256"].upper():
        return wc.build_error_response(
            req, "whisper", "FAILED", "AUDIO_SHA256_MISMATCH",
            f"Pre-inference audio hash mismatch: actual={pre_sha} expected={req['audio_sha256'].upper()}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 4. Load audio safely (mono, 16 kHz, finite)
    try:
        mono, sr, duration_sec = wc.load_audio_mono_16k(audio_path)
    except Exception as exc:
        return wc.build_error_response(
            req, "whisper", "FAILED", "INVALID_AUDIO", f"Audio decode/validation failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 5. Load model offline (Safetensors only) and run bounded chunked transcription
    try:
        processor, model = model_loader(model_dir, tokenizer_dir)
        spans = wc.chunk_indices(len(mono), sr, chunk_sec=CHUNK_DURATION_SEC)
        segments: List[Dict[str, Any]] = []
        texts: List[str] = []
        for s_idx, e_idx in spans:
            chunk = mono[s_idx:e_idx]
            text = chunk_transcriber(processor, model, chunk, sr, lang)
            start_s = round(s_idx / float(sr), 3)
            end_s = round(e_idx / float(sr), 3)
            if text:
                texts.append(text)
                segments.append({"start_sec": start_s, "end_sec": end_s, "text": text})
    except Exception as exc:
        return wc.build_error_response(
            req, "whisper", "FAILED", "INFERENCE_FAILED", f"Whisper inference failed: {exc}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
            model_provenance="fine_tuned",
        )

    # 6. Post-inference input audio integrity check
    post_sha = wc.sha256_file(audio_path)
    if post_sha != pre_sha:
        return wc.build_error_response(
            req, "whisper", "FAILED", "INPUT_MODIFIED_DURING_EXECUTION",
            f"Input audio SHA-256 changed during execution: {post_sha}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    if len(spans) > 1:
        warnings.append(f"Audio duration ({duration_sec:.2f}s) processed in {len(spans)} sequential 30s chunks.")

    return {
        "schema_version": wc.SCHEMA_VERSION,
        "job_id": req["job_id"],
        "case_id": req["case_id"],
        "evidence_id": req["evidence_id"],
        "worker_type": "whisper",
        "input_audio_sha256": pre_sha,
        "status": "COMPLETED",
        "model_provenance": "fine_tuned",
        "model_revision": EXPECTED_WEIGHT_SHA256[:12],
        "checkpoint_integrity_status": "verified",
        "execution_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "results": {
            "detected_language": lang,
            "language_determination_method": "configured_hint" if lang else "auto_detect_default",
            "language_probability": None,  # uncalibrated token probs intentionally omitted
            "audio_duration_sec": round(duration_sec, 6),
            "chunk_duration_sec": CHUNK_DURATION_SEC,
            "timestamp_precision": "chunk_level_30s",
            "timestamp_generation_method": "sequential_fixed_window_chunking",
            "full_transcript": " ".join(texts),
            "segments": segments,
        },
        "warnings": warnings,
        "failure_code": None,
        "failure_message": None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated Whisper Small transcription worker.")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--response", type=Path, required=True)
    args = parser.parse_args()

    req: Optional[Dict[str, Any]] = None
    try:
        req = wc.read_and_validate_request(args.request, "whisper")
        resp = run_whisper_request(req)
    except Exception as exc:
        resp = wc.build_error_response(req, "whisper", "FAILED", "INVALID_REQUEST", str(exc))

    wc.write_response_atomic(args.response, resp)
    return 0 if resp["status"] == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
