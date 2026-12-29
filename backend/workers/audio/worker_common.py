"""
M8C.6F.3 — Shared standalone utilities for isolated audio ML workers.

Design constraints:
- ZERO imports from FastAPI, SQLAlchemy, Pydantic, or app.core.config.
- Uses stdlib only (plus optional soundfile/numpy/torch inside helpers).
- Safe under Python isolated mode (-I) with zero inherited PYTHONPATH.
- Never modifies input audio working copies.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "audio_worker.v1"
MAX_REQUEST_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
TARGET_SAMPLE_RATE = 16000

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Repository root relative to backend/workers/audio/worker_common.py
REPO_ROOT = Path(__file__).resolve().parents[3]


def enforce_offline_env() -> None:
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["DO_NOT_TRACK"] = "1"
    os.environ["OTEL_SDK_DISABLED"] = "true"
    os.environ["PYANNOTE_METRICS_ENABLED"] = "0"
    os.environ["TORCH_FORCE_WEIGHTS_ONLY_LOAD"] = "1"
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    os.environ.setdefault("OMP_NUM_THREADS", "2")
    os.environ.setdefault("MKL_NUM_THREADS", "2")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def read_and_validate_request(request_path: Path, expected_worker_type: str) -> Dict[str, Any]:
    if not request_path.is_file():
        raise ValueError(f"Request file not found: {request_path}")
    size = request_path.stat().st_size
    if size <= 0 or size > MAX_REQUEST_BYTES:
        raise ValueError(f"Request JSON size {size}B outside allowed bounds (1..{MAX_REQUEST_BYTES}B).")
    req = json.loads(request_path.read_text(encoding="utf-8"))
    if not isinstance(req, dict):
        raise ValueError("Request root must be a JSON object.")
    if req.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version: {req.get('schema_version')!r}")
    if req.get("worker_type") != expected_worker_type:
        raise ValueError(
            f"Unsupported worker_type {req.get('worker_type')!r} for {expected_worker_type} worker."
        )
    required = ("job_id", "case_id", "evidence_id", "audio_path", "audio_sha256", "model_id")
    for field in required:
        val = req.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing or invalid required string field: {field!r}")
    if not _SHA256_RE.match(req["audio_sha256"]):
        raise ValueError("Invalid audio_sha256 format.")
    exp_msha = req.get("expected_checkpoint_manifest_sha256")
    if exp_msha is not None and (not isinstance(exp_msha, str) or not _SHA256_RE.match(exp_msha)):
        raise ValueError("Invalid expected_checkpoint_manifest_sha256 format.")
    return req


def write_response_atomic(response_path: Path, payload: Dict[str, Any]) -> None:
    response_path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError(f"Response JSON size {len(raw)}B exceeds limit {MAX_RESPONSE_BYTES}B.")
    tmp_path = response_path.with_suffix(response_path.suffix + ".tmp")
    tmp_path.write_bytes(raw)
    os.replace(tmp_path, response_path)


def build_error_response(
    req: Optional[Dict[str, Any]],
    worker_type: str,
    status: str,
    failure_code: str,
    failure_message: str,
    execution_ms: float = 0.0,
    model_provenance: str = "unknown",
    model_revision: Optional[str] = None,
    checkpoint_integrity_status: Optional[str] = None,
    warnings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    r = req or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "job_id": str(r.get("job_id") or "unknown"),
        "case_id": str(r.get("case_id") or "unknown"),
        "evidence_id": str(r.get("evidence_id") or "unknown"),
        "worker_type": worker_type,
        "input_audio_sha256": str(r.get("audio_sha256") or ("0" * 64)).upper(),
        "status": status,
        "model_provenance": model_provenance,
        "model_revision": model_revision,
        "checkpoint_integrity_status": checkpoint_integrity_status,
        "execution_ms": max(0.0, round(float(execution_ms), 3)),
        "results": None,
        "warnings": list(warnings or [])[:100],
        "failure_code": failure_code[:128],
        "failure_message": str(failure_message)[:2000],
    }


def verify_manifest_and_assets(
    manifest_path: Path,
    expected_manifest_sha256: Optional[str],
    repo_root: Path,
    required_weight_rel: str,
    expected_weight_sha256: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """
    Verifies checkpoint_manifest.json hash (if supplied) and every listed file
    hash inside the manifest before model loading. Returns (manifest, fail_code, fail_msg).
    """
    if not manifest_path.is_file():
        return None, "MANIFEST_MISSING", f"Checkpoint manifest not found: {manifest_path}"

    if expected_manifest_sha256 is not None:
        actual_msha = sha256_file(manifest_path)
        if actual_msha != expected_manifest_sha256.upper():
            return (
                None,
                "MANIFEST_SHA256_MISMATCH",
                f"Manifest SHA-256 mismatch: actual={actual_msha} expected={expected_manifest_sha256.upper()}",
            )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, "MANIFEST_INVALID_JSON", f"Failed to parse manifest JSON: {exc}"

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return None, "MANIFEST_INVALID", "Manifest 'files' list is missing or empty."

    root_resolved = repo_root.resolve()
    seen_weight = False
    for entry in files:
        rel = entry.get("relative_path")
        exp_sha = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(exp_sha, str) or not _SHA256_RE.match(exp_sha):
            return None, "MANIFEST_INVALID", f"Invalid manifest file entry: {entry!r}"
        asset_path = (repo_root / rel).resolve()
        try:
            asset_path.relative_to(root_resolved)
        except ValueError:
            return None, "PATH_TRAVERSAL_REJECTED", f"Manifest asset escapes repo root: {rel}"
        if not asset_path.is_file():
            return None, "CHECKPOINT_ASSET_MISSING", f"Required model asset missing: {rel}"
        actual_sha = sha256_file(asset_path)
        if actual_sha != exp_sha.upper():
            return (
                None,
                "MODEL_WEIGHT_HASH_MISMATCH" if rel == required_weight_rel else "MODEL_ASSET_HASH_MISMATCH",
                f"Hash mismatch for {rel}: actual={actual_sha} expected={exp_sha.upper()}",
            )
        if rel == required_weight_rel:
            if actual_sha != expected_weight_sha256.upper():
                return (
                    None,
                    "MODEL_WEIGHT_HASH_MISMATCH",
                    f"Weight SHA-256 mismatch against pinned hash for {rel}.",
                )
            seen_weight = True

    if not seen_weight:
        return None, "MODEL_WEIGHT_NOT_IN_MANIFEST", f"Required weight {required_weight_rel} absent from manifest."

    return manifest, None, None


def load_audio_mono_16k(audio_path: Path) -> Tuple[Any, int, float]:
    """
    Loads audio safely via soundfile, converts to mono float32, resamples to
    16 kHz via scipy/linear fallback if needed, and validates finiteness.
    """
    import numpy as np
    import soundfile as sf

    if not audio_path.is_file():
        raise FileNotFoundError(f"Audio file missing: {audio_path}")

    audio, sr = sf.read(str(audio_path), dtype="float32", always_2d=True)
    if audio.shape[0] == 0:
        raise ValueError("Audio file contains zero samples.")
    mono = np.mean(audio, axis=1, dtype=np.float32) if audio.shape[1] > 1 else audio[:, 0]
    if not np.isfinite(mono).all():
        raise ValueError("Audio file contains non-finite samples (NaN/Inf).")

    if int(sr) != TARGET_SAMPLE_RATE:
        target_len = max(1, int(round(len(mono) * TARGET_SAMPLE_RATE / float(sr))))
        x_old = np.linspace(0.0, 1.0, num=len(mono), endpoint=False)
        x_new = np.linspace(0.0, 1.0, num=target_len, endpoint=False)
        mono = np.interp(x_new, x_old, mono).astype(np.float32)
        sr = TARGET_SAMPLE_RATE

    duration_sec = float(len(mono)) / float(sr)
    return mono, int(sr), duration_sec


def chunk_indices(total_samples: int, sample_rate: int, chunk_sec: float = 30.0) -> List[Tuple[int, int]]:
    chunk_len = max(1, int(round(chunk_sec * sample_rate)))
    if total_samples <= chunk_len:
        return [(0, total_samples)]
    spans: List[Tuple[int, int]] = []
    start = 0
    while start < total_samples:
        end = min(total_samples, start + chunk_len)
        spans.append((start, end))
        start = end
    return spans
