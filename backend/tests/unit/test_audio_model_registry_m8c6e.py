"""
Isolated unit tests for M8C.6E unified audio model registry & status contract.

- Uses temporary directories and monkeypatched settings only.
- Zero ML library imports (torch, transformers, pyannote.audio).
- Zero database, S3, or network access.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.auth import get_current_user
from app.core.config import settings
from app.main import app
from app.models.user import User
from app.services.audio.model_registry import (
    COMMUNITY_1_REVISION,
    VALID_MODEL_STATUSES,
    inspect_audio_models_status,
)


def _make_fake_venv(base: Path, name: str, packages: list[str]) -> Path:
    venv = base / name
    exe = venv / "Scripts" / "python.exe"
    exe.parent.mkdir(parents=True, exist_ok=True)
    exe.write_text("", encoding="utf-8")
    sp = venv / "Lib" / "site-packages"
    sp.mkdir(parents=True, exist_ok=True)
    for pkg in packages:
        (sp / pkg.split(".")[0]).mkdir(parents=True, exist_ok=True)
    return exe


def _populate_full_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, manifest_valid: bool = True):
    models_root = tmp_path / "models"

    # Whisper ASR
    asr_ckpt = models_root / "asr" / "checkpoints" / "latest"
    asr_ckpt.mkdir(parents=True)
    (asr_ckpt / "model.safetensors").write_bytes(b"fake")
    asr_tok = models_root / "asr" / "tokenizer"
    asr_tok.mkdir(parents=True)
    (asr_tok / "tokenizer.json").write_text("{}", encoding="utf-8")
    asr_cfg = models_root / "asr" / "config"
    asr_cfg.mkdir(parents=True)
    (asr_cfg / "training_metadata.json").write_text(json.dumps({"version": "1.0"}), encoding="utf-8")

    # AST Event Classification
    ev_ckpt = models_root / "audio_classification" / "checkpoints" / "latest"
    ev_ckpt.mkdir(parents=True)
    (ev_ckpt / "model.safetensors").write_bytes(b"fake")
    ev_cfg = models_root / "audio_classification" / "config"
    ev_cfg.mkdir(parents=True)
    (ev_cfg / "training_metadata.json").write_text(json.dumps({"version": "1.0"}), encoding="utf-8")

    # Community-1 Safetensors + PLDA
    safe_dir = models_root / "diarization" / "checkpoints" / "community_1_safe"
    (safe_dir / "segmentation").mkdir(parents=True)
    (safe_dir / "embedding").mkdir(parents=True)
    (safe_dir / "segmentation" / "model.safetensors").write_bytes(b"seg")
    (safe_dir / "segmentation" / "model_metadata.json").write_text("{}", encoding="utf-8")
    (safe_dir / "embedding" / "model.safetensors").write_bytes(b"emb")
    (safe_dir / "embedding" / "model_metadata.json").write_text("{}", encoding="utf-8")
    manifest = {
        "source_revision": COMMUNITY_1_REVISION,
        "all_validations_passed": manifest_valid,
        "components": {"segmentation": {}, "embedding": {}},
    }
    (safe_dir / "conversion_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    plda_dir = models_root / "diarization" / "checkpoints" / "community_1" / "plda"
    plda_dir.mkdir(parents=True)
    (plda_dir / "plda.npz").write_bytes(b"plda")
    (plda_dir / "xvec_transform.npz").write_bytes(b"xvec")

    audio_py = _make_fake_venv(tmp_path, "venv-audio", ["torch", "transformers", "safetensors", "soundfile"])
    diar_py = _make_fake_venv(tmp_path, "venv-diarization-v4", ["torch", "pyannote", "safetensors", "soundfile"])

    monkeypatch.setattr(settings, "AUDIO_MODELS_ROOT", str(models_root))
    monkeypatch.setattr(settings, "AUDIO_ASR_MODEL_PATH", str(asr_ckpt))
    monkeypatch.setattr(settings, "AUDIO_ASR_TOKENIZER_PATH", str(asr_tok))
    monkeypatch.setattr(settings, "AUDIO_EVENT_MODEL_PATH", str(ev_ckpt))
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_SAFE_MODEL_PATH", str(safe_dir))
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_PLDA_PATH", str(plda_dir))
    monkeypatch.setattr(settings, "AUDIO_RUNTIME_PYTHON", str(audio_py))
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_RUNTIME_PYTHON", str(diar_py))
    monkeypatch.setattr(settings, "AUDIO_ASR_BACKEND", "auto")
    monkeypatch.setattr(settings, "AUDIO_EVENT_BACKEND", "auto")
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_BACKEND", "auto")
    monkeypatch.setattr(settings, "AUDIO_ALLOW_PRETRAINED_FALLBACK", False)
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", False)
    return models_root, safe_dir


def test_full_local_detection_and_integration_pending(tmp_path, monkeypatch):
    _populate_full_workspace(tmp_path, monkeypatch)
    res = inspect_audio_models_status()

    assert res["schema_version"] == "m8c.6e.v1"
    for key in ("asr", "diarization", "event_classification"):
        assert res[key]["status"] in VALID_MODEL_STATUSES
        assert res[key]["model_ready"] is True
        assert res[key]["standalone_validated"] is True
        assert res[key]["application_integration_ready"] is False
        assert res[key]["checkpoint_integrity_status"] == "manifest_verified_not_rehashed"
        assert res[key]["fallback_policy"] == "no_silent_fallback"

    # Fine-tuned models
    assert res["asr"]["status"] == "fine_tuned"
    assert res["asr"]["model_provenance"] == "fine_tuned"
    assert res["asr"]["is_fine_tuned_checkpoint"] is True
    assert res["event_classification"]["status"] == "fine_tuned"
    assert res["event_classification"]["is_fine_tuned_checkpoint"] is True

    # Community-1 is strictly pretrained, NOT fine_tuned
    diar = res["diarization"]
    assert diar["status"] == "pretrained"
    assert diar["model_provenance"] == "pretrained"
    assert diar["is_fine_tuned_checkpoint"] is False
    assert diar["unrestricted_pickle_fallback_allowed"] is False
    assert diar["legacy_pyannote_3_1_active"] is False
    assert diar["pyannote_ready"] is True


def test_missing_checkpoint_no_silent_fallback(tmp_path, monkeypatch):
    _populate_full_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "AUDIO_ASR_MODEL_PATH", str(tmp_path / "does_not_exist"))
    res = inspect_audio_models_status()

    assert res["asr"]["status"] == "unavailable"
    assert res["asr"]["checkpoint_present"] is False
    assert res["asr"]["model_ready"] is False
    assert res["asr"]["fallback_policy"] == "no_silent_fallback"
    assert res["asr"]["unavailable_reason"]


def test_missing_runtime(tmp_path, monkeypatch):
    _populate_full_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_RUNTIME_PYTHON", str(tmp_path / "missing_python.exe"))
    res = inspect_audio_models_status()

    assert res["diarization"]["status"] == "unavailable"
    assert res["diarization"]["runtime_available"] is False
    assert res["diarization"]["model_ready"] is False
    assert res["diarization"]["pyannote_ready"] is False


def test_disabled_backends(tmp_path, monkeypatch):
    _populate_full_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(settings, "AUDIO_ASR_BACKEND", "disabled")
    monkeypatch.setattr(settings, "AUDIO_EVENT_BACKEND", "disabled")
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_BACKEND", "disabled")
    res = inspect_audio_models_status()

    for key in ("asr", "diarization", "event_classification"):
        assert res[key]["status"] == "disabled"
        assert res[key]["model_ready"] is False
        assert res[key]["execution_mode"] == "disabled"


def test_invalid_and_missing_community1_manifest(tmp_path, monkeypatch):
    _, safe_dir = _populate_full_workspace(tmp_path, monkeypatch, manifest_valid=False)
    res_bad = inspect_audio_models_status()
    assert res_bad["diarization"]["status"] == "unavailable"
    assert res_bad["diarization"]["checkpoint_integrity_status"] == "manifest_invalid"
    assert res_bad["diarization"]["model_ready"] is False

    (safe_dir / "conversion_manifest.json").unlink()
    res_missing = inspect_audio_models_status()
    assert res_missing["diarization"]["status"] == "unavailable"
    assert res_missing["diarization"]["checkpoint_integrity_status"] == "manifest_missing"
    assert res_missing["diarization"]["model_ready"] is False


@pytest.mark.asyncio
async def test_status_endpoint_no_ml_deps_backward_compat(tmp_path, monkeypatch):
    _populate_full_workspace(tmp_path, monkeypatch)
    fake_user = User(id="u-test", username="tester", email="t@example.com", hashed_password="x", role="investigator")
    app.dependency_overrides[get_current_user] = lambda: fake_user
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            resp = await ac.get("/api/audio/models/status")
        assert resp.status_code == 200
        data = resp.json()
        assert "runtime" in data and "models" in data
        assert "asr" in data and "diarization" in data and "event_classification" in data
        assert data["asr"]["is_fine_tuned_checkpoint"] is True
        assert data["diarization"]["pyannote_ready"] is True
        assert data["diarization"]["status"] == "pretrained"
        assert data["event_classification"]["is_fine_tuned_checkpoint"] is True
    finally:
        app.dependency_overrides.pop(get_current_user, None)
