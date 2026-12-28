"""
Model Availability & Runtime Capability Inspector.

Truthfully reports whether fine-tuned checkpoints exist under `models/`, whether
ML runtimes (`torch`, `transformers`, `pyannote.audio`, `speechbrain`) are installed,
and which backend mode will execute. Never claims a checkpoint is trained if missing.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Dict

from app.core.config import settings


def _has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ModuleNotFoundError, ValueError):
        return False


def _read_metadata(path: Path) -> Dict[str, Any]:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _has_model_weights(model_dir: Path) -> bool:
    if not model_dir.exists() or not model_dir.is_dir():
        return False
    weight_exts = {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".onnx"}
    return any(p.is_file() and p.suffix.lower() in weight_exts for p in model_dir.iterdir())


def inspect_audio_models_status() -> Dict[str, Any]:
    torch_ok = _has_module("torch")
    transformers_ok = _has_module("transformers")
    peft_ok = _has_module("peft")
    pyannote_ok = _has_module("pyannote.audio")
    speechbrain_ok = _has_module("speechbrain")
    librosa_ok = _has_module("librosa")
    soundfile_ok = _has_module("soundfile")
    numpy_ok = _has_module("numpy")

    cuda_available = False
    if torch_ok:
        try:
            import torch  # type: ignore
            cuda_available = bool(torch.cuda.is_available())
        except Exception:
            cuda_available = False

    asr_ckpt = Path(settings.AUDIO_ASR_MODEL_PATH)
    asr_local_ready = _has_model_weights(asr_ckpt)
    asr_meta = _read_metadata(Path(settings.AUDIO_MODELS_ROOT) / "asr" / "config" / "training_metadata.json")
    if not asr_meta:
        asr_meta = _read_metadata(asr_ckpt.parent / "training_metadata.json")

    event_ckpt = Path(settings.AUDIO_EVENT_MODEL_PATH)
    event_local_ready = _has_model_weights(event_ckpt)
    event_meta = _read_metadata(
        Path(settings.AUDIO_MODELS_ROOT) / "audio_classification" / "config" / "training_metadata.json"
    )
    if not event_meta:
        event_meta = _read_metadata(event_ckpt.parent / "training_metadata.json")

    return {
        "runtime": {
            "device": "cuda" if cuda_available else "cpu",
            "cuda_available": cuda_available,
            "torch": torch_ok,
            "transformers": transformers_ok,
            "peft": peft_ok,
            "pyannote_audio": pyannote_ok,
            "speechbrain": speechbrain_ok,
            "librosa": librosa_ok,
            "soundfile": soundfile_ok,
            "numpy": numpy_ok,
        },
        "asr": {
            "configured_backend": settings.AUDIO_ASR_BACKEND,
            "base_model": settings.AUDIO_ASR_BASE_MODEL,
            "local_checkpoint_path": str(asr_ckpt),
            "local_checkpoint_present": asr_local_ready,
            "is_fine_tuned_checkpoint": asr_local_ready,
            "can_run_local_inference": bool(torch_ok and transformers_ok and (asr_local_ready or settings.AUDIO_ASR_BACKEND in ("auto", "huggingface"))),
            "training_metadata_present": bool(asr_meta),
        },
        "diarization": {
            "configured_backend": settings.AUDIO_DIARIZATION_BACKEND,
            "model_id": settings.AUDIO_DIARIZATION_MODEL_ID,
            "hf_token_configured": bool(settings.HF_TOKEN),
            "pyannote_ready": bool(pyannote_ok and settings.HF_TOKEN),
            "speechbrain_ready": bool(speechbrain_ok and torch_ok),
        },
        "event_classification": {
            "configured_backend": settings.AUDIO_EVENT_BACKEND,
            "base_model": settings.AUDIO_EVENT_BASE_MODEL,
            "local_checkpoint_path": str(event_ckpt),
            "local_checkpoint_present": event_local_ready,
            "is_fine_tuned_checkpoint": event_local_ready,
            "can_run_local_inference": bool(torch_ok and transformers_ok and (event_local_ready or settings.AUDIO_EVENT_BACKEND in ("auto", "huggingface"))),
            "threshold": settings.AUDIO_EVENT_THRESHOLD,
            "training_metadata_present": bool(event_meta),
        },
    }
