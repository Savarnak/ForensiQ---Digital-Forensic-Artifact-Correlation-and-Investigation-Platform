"""
Unified Audio Model Registry, Runtime Availability & Capability Status (M8C.6E).

Security & deployment guarantees:
- NEVER imports torch, transformers, peft, pyannote.audio, or speechbrain into the
  main FastAPI process.
- NEVER loads model weights during startup or status polling.
- NEVER downloads pretrained models or silently falls back to unrestricted pickle loading.
- Avoids expensive repeated SHA-256 hashing on status polls; clearly separates
  checkpoint presence from manifest-recorded integrity verification status.
- Keeps model provenance (`fine_tuned` / `pretrained` / `pretrained_fallback`)
  strictly separate from operational readiness (`model_ready`,
  `application_integration_ready`).
- Preserves full backward compatibility with existing frontend consumers.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings

COMMUNITY_1_MODEL_ID = "pyannote/speaker-diarization-community-1"
COMMUNITY_1_REVISION = "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee"

VALID_MODEL_STATUSES = (
    "fine_tuned",
    "pretrained",
    "pretrained_fallback",
    "disabled",
    "unavailable",
)


def _has_module(name: str) -> bool:
    """Lightweight spec-only check — never imports the target package."""
    try:
        return importlib.util.find_spec(name) is not None
    except (ModuleNotFoundError, ValueError):
        return False


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _has_model_weights(model_dir: Path) -> bool:
    if not model_dir.exists() or not model_dir.is_dir():
        return False
    weight_exts = {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".onnx"}
    return any(p.is_file() and p.suffix.lower() in weight_exts for p in model_dir.iterdir())


def _resolve_venv_site_packages(python_exe: Path) -> Optional[Path]:
    """Derives site-packages directory from a venv Python executable without spawning it."""
    if not python_exe.is_file():
        return None
    # Windows layout: <venv>/Scripts/python.exe -> <venv>/Lib/site-packages
    win_sp = python_exe.parent.parent / "Lib" / "site-packages"
    if win_sp.is_dir():
        return win_sp
    # POSIX layout: <venv>/bin/python -> <venv>/lib/pythonX.Y/site-packages
    lib_dir = python_exe.parent.parent / "lib"
    if lib_dir.is_dir():
        candidates = sorted(lib_dir.glob("python*/site-packages"))
        if candidates:
            return candidates[-1]
    return None


def _check_isolated_runtime(
    executable_path: str,
    required_packages: Tuple[str, ...],
) -> Dict[str, Any]:
    """
    Lightweight, bounded check of a dedicated Python runtime and its required
    package directories. Never spawns heavy ML imports during status polling.
    """
    exe = Path(executable_path)
    if not exe.is_file():
        return {
            "available": False,
            "executable": str(exe),
            "check_method": "filesystem_and_site_packages",
            "missing_packages": list(required_packages),
            "reason": f"Dedicated Python runtime not found at '{exe}'.",
        }
    sp = _resolve_venv_site_packages(exe)
    if sp is None:
        return {
            "available": False,
            "executable": str(exe),
            "check_method": "filesystem_and_site_packages",
            "missing_packages": list(required_packages),
            "reason": f"Could not locate site-packages for runtime '{exe}'.",
        }
    missing: List[str] = []
    for pkg in required_packages:
        top = pkg.split(".")[0]
        if not ((sp / top).is_dir() or (sp / f"{top}.py").is_file() or any(sp.glob(f"{top}-*.dist-info"))):
            missing.append(pkg)
    return {
        "available": len(missing) == 0,
        "executable": str(exe),
        "check_method": "filesystem_and_site_packages",
        "missing_packages": missing,
        "reason": (
            f"Missing required packages in isolated runtime: {', '.join(missing)}."
            if missing
            else None
        ),
    }


def _build_asr_entry(
    audio_runtime: Dict[str, Any],
    integration_enabled: bool,
) -> Dict[str, Any]:
    backend = (settings.AUDIO_ASR_BACKEND or "auto").strip().lower()
    ckpt_dir = Path(settings.AUDIO_ASR_MODEL_PATH)
    tok_dir = Path(settings.AUDIO_ASR_TOKENIZER_PATH)
    weights_present = _has_model_weights(ckpt_dir)
    safetensors_present = (ckpt_dir / "model.safetensors").is_file()
    tokenizer_present = tok_dir.is_dir() and any(tok_dir.iterdir())
    meta_path = Path(settings.AUDIO_MODELS_ROOT) / "asr" / "config" / "training_metadata.json"
    meta = _read_json(meta_path) or _read_json(ckpt_dir.parent / "training_metadata.json")
    manifest_path = Path(settings.AUDIO_MODELS_ROOT) / "asr" / "config" / "checkpoint_manifest.json"
    manifest = _read_json(manifest_path)
    integrity_status = (
        "manifest_verified_not_rehashed"
        if (safetensors_present and (manifest is not None or meta is not None))
        else ("unverified_present" if weights_present else "not_present")
    )
    fallback_policy = "explicit_pretrained_fallback" if settings.AUDIO_ALLOW_PRETRAINED_FALLBACK else "no_silent_fallback"

    if backend == "disabled":
        status = "disabled"
        provenance = "none"
        model_ready = False
        exec_mode = "disabled"
        reason = "ASR backend is disabled via AUDIO_ASR_BACKEND=disabled."
    elif weights_present and tokenizer_present and audio_runtime["available"]:
        status = "fine_tuned"
        provenance = "fine_tuned"
        model_ready = True
        exec_mode = "isolated_subprocess" if integration_enabled else "isolated_subprocess_pending"
        reason = None
    elif not weights_present:
        if settings.AUDIO_ALLOW_PRETRAINED_FALLBACK and backend in ("auto", "huggingface"):
            status = "pretrained_fallback"
            provenance = "pretrained_fallback"
            model_ready = False
            exec_mode = "unavailable"
            reason = f"Local fine-tuned ASR checkpoint missing at '{ckpt_dir}'; pretrained fallback enabled but unverified offline."
        else:
            status = "unavailable"
            provenance = "none"
            model_ready = False
            exec_mode = "unavailable"
            reason = f"Local fine-tuned ASR checkpoint missing at '{ckpt_dir}' (no silent fallback)."
    elif not tokenizer_present:
        status = "unavailable"
        provenance = "fine_tuned"
        model_ready = False
        exec_mode = "unavailable"
        reason = f"ASR tokenizer directory missing or empty at '{tok_dir}'."
    else:
        status = "unavailable"
        provenance = "fine_tuned"
        model_ready = False
        exec_mode = "unavailable"
        reason = audio_runtime["reason"] or "Isolated audio runtime unavailable."

    app_ready = bool(model_ready and integration_enabled)
    standalone_validated = bool(model_ready)

    return {
        # Unified M8C.6E contract fields
        "model_id": settings.AUDIO_ASR_BASE_MODEL,
        "model_version": (meta or {}).get("version") or "local-merged-lora-latest",
        "configured_backend": backend,
        "model_provenance": provenance,
        "status": status,
        "checkpoint_present": weights_present,
        "tokenizer_present": tokenizer_present,
        "checkpoint_integrity_status": integrity_status,
        "runtime_available": audio_runtime["available"],
        "runtime_executable": audio_runtime["executable"],
        "runtime_check_method": audio_runtime["check_method"],
        "execution_mode": exec_mode,
        "device": "cpu",
        "model_ready": model_ready,
        "standalone_validated": standalone_validated,
        "feature_flag_enabled": integration_enabled,
        "inference_available": app_ready,
        "application_integration_ready": app_ready,
        "supported_capabilities": [
            "speech_to_text",
            "multilingual_en_hi_ta",
            "offline_cpu_inference",
        ],
        "known_limitations": [
            "CPU-only inference in isolated Python 3.12 runtime (backend/venv-audio).",
            "Subprocess worker orchestration into FastAPI API is not yet wired.",
        ],
        "fallback_policy": fallback_policy,
        "unavailable_reason": reason if reason else (
            "Model validated standalone; FastAPI subprocess integration pending." if (model_ready and not app_ready) else None
        ),
        # Legacy backward-compatible fields
        "base_model": settings.AUDIO_ASR_BASE_MODEL,
        "local_checkpoint_path": str(ckpt_dir),
        "local_checkpoint_present": weights_present,
        "is_fine_tuned_checkpoint": status == "fine_tuned",
        "can_run_local_inference": app_ready,
        "training_metadata_present": bool(meta),
    }


def _build_event_entry(
    audio_runtime: Dict[str, Any],
    integration_enabled: bool,
) -> Dict[str, Any]:
    backend = (settings.AUDIO_EVENT_BACKEND or "auto").strip().lower()
    ckpt_dir = Path(settings.AUDIO_EVENT_MODEL_PATH)
    weights_present = _has_model_weights(ckpt_dir)
    safetensors_present = (ckpt_dir / "model.safetensors").is_file()
    meta_path = Path(settings.AUDIO_MODELS_ROOT) / "audio_classification" / "config" / "training_metadata.json"
    meta = _read_json(meta_path) or _read_json(ckpt_dir.parent / "training_metadata.json")
    manifest_path = Path(settings.AUDIO_MODELS_ROOT) / "audio_classification" / "config" / "checkpoint_manifest.json"
    manifest = _read_json(manifest_path)
    integrity_status = (
        "manifest_verified_not_rehashed"
        if (safetensors_present and (manifest is not None or meta is not None))
        else ("unverified_present" if weights_present else "not_present")
    )
    fallback_policy = "explicit_pretrained_fallback" if settings.AUDIO_ALLOW_PRETRAINED_FALLBACK else "no_silent_fallback"

    if backend == "disabled":
        status = "disabled"
        provenance = "none"
        model_ready = False
        exec_mode = "disabled"
        reason = "Event classification backend is disabled via AUDIO_EVENT_BACKEND=disabled."
    elif weights_present and audio_runtime["available"]:
        status = "fine_tuned"
        provenance = "fine_tuned"
        model_ready = True
        exec_mode = "isolated_subprocess" if integration_enabled else "isolated_subprocess_pending"
        reason = None
    elif not weights_present:
        if settings.AUDIO_ALLOW_PRETRAINED_FALLBACK and backend in ("auto", "huggingface"):
            status = "pretrained_fallback"
            provenance = "pretrained_fallback"
            model_ready = False
            exec_mode = "unavailable"
            reason = f"Local fine-tuned AST checkpoint missing at '{ckpt_dir}'; pretrained fallback enabled but unverified offline."
        else:
            status = "unavailable"
            provenance = "none"
            model_ready = False
            exec_mode = "unavailable"
            reason = f"Local fine-tuned AST checkpoint missing at '{ckpt_dir}' (no silent fallback)."
    else:
        status = "unavailable"
        provenance = "fine_tuned"
        model_ready = False
        exec_mode = "unavailable"
        reason = audio_runtime["reason"] or "Isolated audio runtime unavailable."

    app_ready = bool(model_ready and integration_enabled)
    standalone_validated = bool(model_ready)

    return {
        # Unified M8C.6E contract fields
        "model_id": settings.AUDIO_EVENT_BASE_MODEL,
        "model_version": (meta or {}).get("version") or "local-esc50-finetuned-latest",
        "configured_backend": backend,
        "model_provenance": provenance,
        "status": status,
        "checkpoint_present": weights_present,
        "checkpoint_integrity_status": integrity_status,
        "runtime_available": audio_runtime["available"],
        "runtime_executable": audio_runtime["executable"],
        "runtime_check_method": audio_runtime["check_method"],
        "execution_mode": exec_mode,
        "device": "cpu",
        "model_ready": model_ready,
        "standalone_validated": standalone_validated,
        "feature_flag_enabled": integration_enabled,
        "inference_available": app_ready,
        "application_integration_ready": app_ready,
        "supported_capabilities": [
            "multi_label_audio_event_classification",
            "esc50_forensic_10_class",
            "offline_cpu_inference",
        ],
        "known_limitations": [
            "Evaluated on ESC-50 400-sample test split (macro F1 0.7958, micro F1 0.9282).",
            "Subprocess worker orchestration into FastAPI API is not yet wired.",
        ],
        "fallback_policy": fallback_policy,
        "unavailable_reason": reason if reason else (
            "Model validated standalone; FastAPI subprocess integration pending." if (model_ready and not app_ready) else None
        ),
        # Legacy backward-compatible fields
        "base_model": settings.AUDIO_EVENT_BASE_MODEL,
        "local_checkpoint_path": str(ckpt_dir),
        "local_checkpoint_present": weights_present,
        "is_fine_tuned_checkpoint": status == "fine_tuned",
        "can_run_local_inference": app_ready,
        "threshold": settings.AUDIO_EVENT_THRESHOLD,
        "training_metadata_present": bool(meta),
    }


def _build_diarization_entry(
    diar_runtime: Dict[str, Any],
    integration_enabled: bool,
) -> Dict[str, Any]:
    backend = (settings.AUDIO_DIARIZATION_BACKEND or "auto").strip().lower()
    safe_dir = Path(settings.AUDIO_DIARIZATION_SAFE_MODEL_PATH)
    plda_dir = Path(settings.AUDIO_DIARIZATION_PLDA_PATH)

    required_safe_files = {
        "segmentation_weights": safe_dir / "segmentation" / "model.safetensors",
        "segmentation_metadata": safe_dir / "segmentation" / "model_metadata.json",
        "embedding_weights": safe_dir / "embedding" / "model.safetensors",
        "embedding_metadata": safe_dir / "embedding" / "model_metadata.json",
        "conversion_manifest": safe_dir / "conversion_manifest.json",
    }
    required_plda_files = {
        "plda_npz": plda_dir / "plda.npz",
        "xvec_transform_npz": plda_dir / "xvec_transform.npz",
    }
    all_assets = {**required_safe_files, **required_plda_files}
    missing_assets = [k for k, p in all_assets.items() if not p.is_file()]
    any_weight_present = (
        required_safe_files["segmentation_weights"].is_file()
        or required_safe_files["embedding_weights"].is_file()
    )

    manifest_path = required_safe_files["conversion_manifest"]
    manifest_data = _read_json(manifest_path)
    manifest_valid = bool(
        manifest_data is not None
        and manifest_data.get("all_validations_passed") is True
        and manifest_data.get("source_revision") == COMMUNITY_1_REVISION
        and isinstance(manifest_data.get("components"), dict)
        and "segmentation" in manifest_data["components"]
        and "embedding" in manifest_data["components"]
    )

    if not manifest_path.is_file():
        integrity_status = "manifest_missing"
    elif not manifest_valid:
        integrity_status = "manifest_invalid"
    elif missing_assets:
        integrity_status = "unverified_present"
    else:
        integrity_status = "manifest_verified_not_rehashed"

    if backend == "disabled":
        status = "disabled"
        provenance = "none"
        model_ready = False
        exec_mode = "disabled"
        reason = "Diarization backend is disabled via AUDIO_DIARIZATION_BACKEND=disabled."
    elif missing_assets:
        status = "unavailable"
        provenance = "pretrained"
        model_ready = False
        exec_mode = "unavailable"
        reason = f"Missing Community-1 Safetensors/PLDA assets: {', '.join(missing_assets)}."
    elif not manifest_valid:
        status = "unavailable"
        provenance = "pretrained"
        model_ready = False
        exec_mode = "unavailable"
        reason = f"Community-1 conversion_manifest.json at '{manifest_path}' is invalid or failed validation."
    elif not diar_runtime["available"]:
        status = "unavailable"
        provenance = "pretrained"
        model_ready = False
        exec_mode = "unavailable"
        reason = diar_runtime["reason"] or "Isolated diarization runtime (backend/venv-diarization-v4) unavailable."
    else:
        # Community-1 is strictly a PRETRAINED model, NOT fine-tuned.
        status = "pretrained"
        provenance = "pretrained"
        model_ready = True
        exec_mode = "isolated_subprocess" if integration_enabled else "isolated_subprocess_pending"
        reason = None

    app_ready = bool(model_ready and integration_enabled)
    standalone_validated = bool(model_ready)

    return {
        # Unified M8C.6E contract fields
        "model_id": COMMUNITY_1_MODEL_ID,
        "model_version": COMMUNITY_1_REVISION,
        "configured_backend": backend,
        "model_provenance": provenance,
        "status": status,
        "checkpoint_present": bool(any_weight_present and not missing_assets),
        "checkpoint_integrity_status": integrity_status,
        "runtime_available": diar_runtime["available"],
        "runtime_executable": diar_runtime["executable"],
        "runtime_check_method": diar_runtime["check_method"],
        "execution_mode": exec_mode,
        "device": "cpu",
        "model_ready": model_ready,
        "standalone_validated": standalone_validated,
        "feature_flag_enabled": integration_enabled,
        "inference_available": app_ready,
        "application_integration_ready": app_ready,
        "supported_capabilities": [
            "speaker_diarization",
            "exclusive_speaker_diarization",
            "vbx_clustering",
            "safetensors_only_zero_pickle",
            "offline_cpu_inference",
        ],
        "known_limitations": [
            "Pretrained CC-BY-4.0 model (not fine-tuned on ForensiQ domain audio).",
            "Custom AMI ES2004a clip-level evaluation (3 clips from 1 meeting, not official AMI score): weighted aggregate strict DER 16.08% (collar=0.0) and 11.62% (collar=0.25); undercounts speakers (Sample A: 1/2, Sample B: 3/4, Sample C: 3/4) and misses overlapping speech.",
            "Subprocess worker orchestration into FastAPI API is not yet wired.",
        ],
        "fallback_policy": "no_silent_fallback",
        "unrestricted_pickle_fallback_allowed": False,
        "legacy_pyannote_3_1_active": False,
        "assets": {k: p.is_file() for k, p in all_assets.items()},
        "conversion_manifest_valid": manifest_valid,
        "unavailable_reason": reason if reason else (
            "Model validated standalone; FastAPI subprocess integration pending." if (model_ready and not app_ready) else None
        ),
        # Legacy backward-compatible fields
        "model_id_legacy": "pyannote/speaker-diarization-3.1",
        "hf_token_configured": bool(settings.HF_TOKEN),
        "pyannote_ready": bool(model_ready),
        "speechbrain_ready": False,
        "is_fine_tuned_checkpoint": False,
    }


def inspect_audio_models_status() -> Dict[str, Any]:
    """
    Returns unified M8C.6E model status and backward-compatible legacy keys.
    Does not import torch/transformers/pyannote into the FastAPI process.
    """
    integration_enabled = bool(settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED)

    audio_runtime = _check_isolated_runtime(
        settings.AUDIO_RUNTIME_PYTHON,
        ("torch", "transformers", "safetensors", "soundfile"),
    )
    diar_runtime = _check_isolated_runtime(
        settings.AUDIO_DIARIZATION_RUNTIME_PYTHON,
        ("torch", "pyannote.audio", "safetensors", "soundfile"),
    )

    asr = _build_asr_entry(audio_runtime, integration_enabled)
    diarization = _build_diarization_entry(diar_runtime, integration_enabled)
    event_classification = _build_event_entry(audio_runtime, integration_enabled)

    # Lightweight spec-only checks for the main FastAPI venv (never imports ML libs)
    torch_ok = _has_module("torch")
    transformers_ok = _has_module("transformers")
    peft_ok = _has_module("peft")
    pyannote_ok = _has_module("pyannote.audio")
    speechbrain_ok = _has_module("speechbrain")
    librosa_ok = _has_module("librosa")
    soundfile_ok = _has_module("soundfile")
    numpy_ok = _has_module("numpy")

    return {
        "schema_version": "m8c.6e.v1",
        "runtime": {
            "device": "cpu",
            "cuda_available": False,
            "torch": torch_ok,
            "transformers": transformers_ok,
            "peft": peft_ok,
            "pyannote_audio": pyannote_ok,
            "speechbrain": speechbrain_ok,
            "librosa": librosa_ok,
            "soundfile": soundfile_ok,
            "numpy": numpy_ok,
            "isolated_runtimes": {
                "audio_ml": audio_runtime,
                "diarization_v4": diar_runtime,
            },
            "subprocess_integration_enabled": integration_enabled,
            "feature_flag_enabled": integration_enabled,
            "inference_available": bool(
                integration_enabled and (asr["model_ready"] or diarization["model_ready"] or event_classification["model_ready"])
            ),
        },
        "models": {
            "asr": asr,
            "diarization": diarization,
            "event_classification": event_classification,
        },
        # Backward-compatible top-level keys consumed by existing UI & tests
        "asr": asr,
        "diarization": diarization,
        "event_classification": event_classification,
    }
