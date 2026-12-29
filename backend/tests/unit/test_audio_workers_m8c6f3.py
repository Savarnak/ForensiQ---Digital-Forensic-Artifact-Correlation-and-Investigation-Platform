"""
M8C.6F.3 — Isolated unit tests for Whisper & AST workers (NO real model inference).

Uses synthetic WAV files, fake checkpoint manifests, mocked model loaders,
and validates every emitted response against the backend Pydantic
AudioWorkerResponse contract.
"""
from __future__ import annotations

import hashlib
import json
import sys
import wave
from pathlib import Path

import pytest

from app.services.audio.worker_contracts import AudioWorkerResponse

WORKERS_DIR = Path(__file__).resolve().parents[2] / "workers" / "audio"
if str(WORKERS_DIR) not in sys.path:
    sys.path.insert(0, str(WORKERS_DIR))

import ast_worker  # type: ignore  # noqa: E402
import whisper_worker  # type: ignore  # noqa: E402
import worker_common as wc  # type: ignore  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _write_wav(path: Path, duration_sec: float = 1.0, sr: int = 16000) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = int(duration_sec * sr)
    pcm = b"\x00\x00" * n
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm)
    return _sha256_file(path)


def _setup_fake_whisper_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    model_dir = tmp_path / "models" / "asr" / "checkpoints" / "latest"
    tok_dir = tmp_path / "models" / "asr" / "tokenizer"
    cfg_dir = tmp_path / "models" / "asr" / "config"
    model_dir.mkdir(parents=True)
    tok_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    wfile = model_dir / "model.safetensors"
    wfile.write_bytes(b"fake-whisper-weights")
    wsha = _sha256_file(wfile)
    manifest = {
        "files": [
            {"relative_path": whisper_worker.EXPECTED_WEIGHT_REL, "sha256": wsha}
        ]
    }
    mpath = cfg_dir / "checkpoint_manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(whisper_worker, "EXPECTED_WEIGHT_SHA256", wsha)
    return mpath, _sha256_file(mpath), wfile


def _setup_fake_ast_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    model_dir = tmp_path / "models" / "audio_classification" / "checkpoints" / "latest"
    cfg_dir = tmp_path / "models" / "audio_classification" / "config"
    model_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    wfile = model_dir / "model.safetensors"
    wfile.write_bytes(b"fake-ast-weights")
    wsha = _sha256_file(wfile)
    label_map = {
        "classes": list(ast_worker.EXPECTED_CLASSES),
        "id2label": {str(i): c for i, c in enumerate(ast_worker.EXPECTED_CLASSES)},
        "threshold": 0.35,
    }
    lfile = model_dir / "label_map.json"
    lfile.write_text(json.dumps(label_map), encoding="utf-8")
    manifest = {
        "files": [
            {"relative_path": ast_worker.EXPECTED_WEIGHT_REL, "sha256": wsha},
            {"relative_path": "models/audio_classification/checkpoints/latest/label_map.json", "sha256": _sha256_file(lfile)},
        ]
    }
    mpath = cfg_dir / "checkpoint_manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(ast_worker, "EXPECTED_WEIGHT_SHA256", wsha)
    return mpath, _sha256_file(mpath), wfile


def _base_req(worker_type: str, audio: Path, sha: str, manifest_sha: str | None = None, options=None):
    return {
        "schema_version": "audio_worker.v1",
        "job_id": "job-test",
        "case_id": "case-test",
        "evidence_id": "ev-test",
        "worker_type": worker_type,
        "audio_path": str(audio),
        "audio_sha256": sha,
        "model_id": "test-model",
        "expected_checkpoint_manifest_sha256": manifest_sha,
        "runtime_config": {"device": "cpu", "cpu_threads": 2, "timeout_sec": 30.0},
        "options": options or {},
    }


def test_whisper_success_and_long_audio_chunking(tmp_path, monkeypatch):
    _, msha, _ = _setup_fake_whisper_repo(tmp_path, monkeypatch)
    audio = tmp_path / "long.wav"
    sha = _write_wav(audio, duration_sec=35.0)
    monkeypatch.setattr(wc, "load_audio_mono_16k", lambda _p: (([0.0] * (35 * 16000)), 16000, 35.0))
    req = _base_req("whisper", audio, sha, manifest_sha=msha, options={"language_hint": "ta_in"})

    calls = []

    def fake_transcribe(_p, _m, chunk, sr, lang):
        calls.append((len(chunk), sr, lang))
        return f"chunk-{len(calls)}"

    resp = whisper_worker.run_whisper_request(
        req,
        repo_root=tmp_path,
        model_loader=lambda _a, _b: ("proc", "model"),
        chunk_transcriber=fake_transcribe,
    )
    parsed = AudioWorkerResponse.model_validate(resp)
    assert parsed.status == "COMPLETED"
    assert len(calls) == 2
    assert calls[0][2] == "ta"
    assert parsed.results["full_transcript"] == "chunk-1 chunk-2"
    assert parsed.results["audio_duration_sec"] == 35.0
    assert parsed.results["chunk_duration_sec"] == 30.0
    assert parsed.results["timestamp_precision"] == "chunk_level_30s"
    assert parsed.results["timestamp_generation_method"] == "sequential_fixed_window_chunking"
    assert parsed.results["language_determination_method"] == "configured_hint"
    assert parsed.results["segments"][0]["start_sec"] == 0.0
    assert parsed.results["segments"][1]["start_sec"] == 30.0
    assert _sha256_file(audio) == sha


def test_whisper_rejects_invalid_language_hint(tmp_path, monkeypatch):
    _setup_fake_whisper_repo(tmp_path, monkeypatch)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    req = _base_req("whisper", audio, sha, options={"language_hint": "xx_invalid"})
    resp = whisper_worker.run_whisper_request(req, repo_root=tmp_path)
    parsed = AudioWorkerResponse.model_validate(resp)
    assert parsed.status == "FAILED"
    assert parsed.failure_code == "INVALID_LANGUAGE_HINT"


def test_whisper_rejects_manifest_and_weight_mismatch(tmp_path, monkeypatch):
    _, msha, wfile = _setup_fake_whisper_repo(tmp_path, monkeypatch)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)

    r1 = whisper_worker.run_whisper_request(
        _base_req("whisper", audio, sha, manifest_sha="0" * 64), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r1).failure_code == "MANIFEST_SHA256_MISMATCH"

    wfile.write_bytes(b"tampered")
    r2 = whisper_worker.run_whisper_request(
        _base_req("whisper", audio, sha, manifest_sha=msha), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r2).failure_code == "MODEL_WEIGHT_HASH_MISMATCH"


def test_whisper_rejects_audio_mismatch_and_invalid_audio(tmp_path, monkeypatch):
    _setup_fake_whisper_repo(tmp_path, monkeypatch)
    audio = tmp_path / "a.wav"
    _write_wav(audio)
    r1 = whisper_worker.run_whisper_request(
        _base_req("whisper", audio, "1" * 64), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r1).failure_code == "AUDIO_SHA256_MISMATCH"

    bad_audio = tmp_path / "bad.wav"
    bad_audio.write_bytes(b"not a real wav")

    def _fail_decode(_p):
        raise ValueError("corrupt wav")

    monkeypatch.setattr(wc, "load_audio_mono_16k", _fail_decode)
    r2 = whisper_worker.run_whisper_request(
        _base_req("whisper", bad_audio, _sha256_file(bad_audio)), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r2).failure_code == "INVALID_AUDIO"


def test_whisper_missing_checkpoint_no_fallback(tmp_path):
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    r = whisper_worker.run_whisper_request(_base_req("whisper", audio, sha), repo_root=tmp_path)
    parsed = AudioWorkerResponse.model_validate(r)
    assert parsed.status == "UNAVAILABLE"
    assert parsed.failure_code == "MANIFEST_MISSING"


def test_ast_success_no_forced_argmax_and_long_windows(tmp_path, monkeypatch):
    _, msha, _ = _setup_fake_ast_repo(tmp_path, monkeypatch)
    audio = tmp_path / "long.wav"
    sha = _write_wav(audio, duration_sec=22.0)
    monkeypatch.setattr(wc, "load_audio_mono_16k", lambda _p: (([0.0] * (22 * 16000)), 16000, 22.0))

    # All below threshold -> empty events list (never forced argmax)
    r_empty = ast_worker.run_ast_request(
        _base_req("ast", audio, sha, manifest_sha=msha, options={"threshold": 0.35}),
        repo_root=tmp_path,
        model_loader=lambda _d: ("ext", "mdl"),
        window_predictor=lambda _e, _m, _w, _sr: [0.1] * 10,
    )
    parsed_empty = AudioWorkerResponse.model_validate(r_empty)
    assert parsed_empty.status == "COMPLETED"
    assert parsed_empty.results["events"] == []

    # 3 windows, class 4 peaks in window 2
    call_idx = [0]

    def pred(_e, _m, _w, _sr):
        call_idx[0] += 1
        scores = [0.05] * 10
        if call_idx[0] == 2:
            scores[4] = 0.88
        return scores

    r_hit = ast_worker.run_ast_request(
        _base_req("ast", audio, sha, manifest_sha=msha, options={"threshold": 0.35}),
        repo_root=tmp_path,
        model_loader=lambda _d: ("ext", "mdl"),
        window_predictor=pred,
    )
    parsed_hit = AudioWorkerResponse.model_validate(r_hit)
    assert parsed_hit.status == "COMPLETED"
    assert call_idx[0] == 3
    assert parsed_hit.results["audio_duration_sec"] == 22.0
    assert parsed_hit.results["window_duration_sec"] == 10.0
    assert parsed_hit.results["timestamp_precision"] == "analysis_window_10s"
    assert len(parsed_hit.results["windows"]) == 3
    assert parsed_hit.results["windows"][0]["start_sec"] == 0.0
    assert parsed_hit.results["windows"][0]["end_sec"] == 10.0
    assert parsed_hit.results["windows"][2]["start_sec"] == 20.0
    assert parsed_hit.results["windows"][2]["end_sec"] == 22.0
    assert len(parsed_hit.results["windows"][1]["scores"]) == 10
    assert parsed_hit.results["windows"][1]["scores"]["vehicle_sound"] == 0.88
    assert parsed_hit.results["events"] == [
        {"label": "vehicle_sound", "score": 0.88, "class_id": 4}
    ]
    assert _sha256_file(audio) == sha


def test_ast_rejects_invalid_threshold(tmp_path, monkeypatch):
    _setup_fake_ast_repo(tmp_path, monkeypatch)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio)
    for bad_thr in (-0.1, 1.5, float("nan")):
        r = ast_worker.run_ast_request(
            _base_req("ast", audio, sha, options={"threshold": bad_thr}),
            repo_root=tmp_path,
        )
        assert AudioWorkerResponse.model_validate(r).failure_code == "INVALID_THRESHOLD"


def test_worker_common_rejects_bad_request_and_worker_type(tmp_path):
    p = tmp_path / "req.json"
    p.write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError):
        wc.read_and_validate_request(p, "whisper")

    p.write_text(
        json.dumps(_base_req("ast", tmp_path / "a.wav", "0" * 64)),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Unsupported worker_type"):
        wc.read_and_validate_request(p, "whisper")


def test_unicode_round_trip_tamil_hindi_english(tmp_path):
    sample = "தமிழ் உரை | हिन्दी पाठ | English forensic note"
    payload = {
        "schema_version": "audio_worker.v1",
        "job_id": "u-1",
        "case_id": "c-1",
        "evidence_id": "e-1",
        "worker_type": "whisper",
        "input_audio_sha256": "A" * 64,
        "status": "COMPLETED",
        "model_provenance": "fine_tuned",
        "execution_ms": 1.0,
        "results": {
            "detected_language": "ta",
            "language_determination_method": "configured_hint",
            "audio_duration_sec": 5.0,
            "chunk_duration_sec": 30.0,
            "timestamp_precision": "chunk_level_30s",
            "timestamp_generation_method": "sequential_fixed_window_chunking",
            "full_transcript": sample,
            "segments": [{"start_sec": 0.0, "end_sec": 5.0, "text": sample}],
        },
        "warnings": [],
        "failure_code": None,
        "failure_message": None,
    }
    out = tmp_path / "resp.json"
    wc.write_response_atomic(out, payload)
    loaded = json.loads(out.read_text(encoding="utf-8"))
    parsed = AudioWorkerResponse.model_validate(loaded)
    assert parsed.results["full_transcript"] == sample
    assert parsed.results["segments"][0]["text"] == sample


def test_ast_max_duration_1800s_response_size_bound(tmp_path, monkeypatch):
    _, msha, _ = _setup_fake_ast_repo(tmp_path, monkeypatch)
    audio = tmp_path / "max.wav"
    sha = _write_wav(audio, duration_sec=0.1)
    monkeypatch.setattr(wc, "load_audio_mono_16k", lambda _p: (([0.0] * (1800 * 16000)), 16000, 1800.0))
    resp = ast_worker.run_ast_request(
        _base_req("ast", audio, sha, manifest_sha=msha, options={"threshold": 0.35}),
        repo_root=tmp_path,
        model_loader=lambda _d: ("ext", "mdl"),
        window_predictor=lambda _e, _m, _w, _sr: [0.2] * 10,
    )
    parsed = AudioWorkerResponse.model_validate(resp)
    assert len(parsed.results["windows"]) == 180
    encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
    assert len(encoded) < wc.MAX_RESPONSE_BYTES
