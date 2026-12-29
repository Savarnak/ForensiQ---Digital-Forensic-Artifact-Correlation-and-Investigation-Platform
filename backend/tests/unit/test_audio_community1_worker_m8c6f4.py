"""
M8C.6F.4 — Isolated unit tests for Community-1 worker & safe loader (NO real inference).

Runs cleanly in backend/venv (Python 3.14, zero ML deps). Uses mocked
pipeline loader/runner/extractor and validates every emitted response against
the backend Pydantic AudioWorkerResponse contract.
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

import community1_safe_loader as c1_loader  # type: ignore  # noqa: E402
import community1_worker  # type: ignore  # noqa: E402
import worker_common as wc  # type: ignore  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _write_wav(path: Path, duration_sec: float = 1.0, sr: int = 16000) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    pcm = b"\x00\x00" * int(duration_sec * sr)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm)
    return _sha256_file(path)


def _base_req(audio: Path, sha: str, options=None, manifest_sha=None):
    return {
        "schema_version": "audio_worker.v1",
        "job_id": "job-c1",
        "case_id": "case-c1",
        "evidence_id": "ev-c1",
        "worker_type": "community1",
        "audio_path": str(audio),
        "audio_sha256": sha,
        "model_id": c1_loader.REPO_ID,
        "expected_checkpoint_manifest_sha256": manifest_sha,
        "runtime_config": {"device": "cpu", "cpu_threads": 2, "timeout_sec": 60.0, "batch_size": 2},
        "options": options or {},
    }


def _mock_audio(monkeypatch: pytest.MonkeyPatch, duration_sec: float = 10.0):
    monkeypatch.setattr(wc, "load_audio_mono_16k", lambda _p: ([0.0] * int(duration_sec * 16000), 16000, duration_sec))


def _ok_loader(*_args, **_kwargs):
    return "fake-pipeline"


def _ok_runner(_pipeline, _mono, _sr):
    return "fake-output"


def test_single_and_multi_speaker_with_overlap_union_duration(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 10.0)
    audio = tmp_path / "b.wav"
    sha = _write_wav(audio, 10.0)

    # Single speaker
    r1 = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        pipeline_loader=_ok_loader,
        pipeline_runner=_ok_runner,
        output_extractor=lambda _o: (
            [{"speaker": "SPEAKER_00", "start_sec": 1.0, "end_sec": 5.0}],
            [{"speaker": "SPEAKER_00", "start_sec": 1.0, "end_sec": 5.0}],
            [],
        ),
    )
    p1 = AudioWorkerResponse.model_validate(r1)
    assert p1.status == "COMPLETED"
    assert p1.model_provenance == "pretrained"
    assert p1.results["speaker_count"] == 1
    assert p1.results["total_speech_duration_sec"] == 4.0
    assert p1.results["total_overlap_duration_sec"] == 0.0
    assert "embeddings" not in p1.results

    # Multi-speaker with overlap (union speech = 7.0s, NOT 9.0s!)
    r2 = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        pipeline_loader=_ok_loader,
        pipeline_runner=_ok_runner,
        output_extractor=lambda _o: (
            [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0},
                {"speaker": "SPEAKER_01", "start_sec": 3.0, "end_sec": 7.0},
            ],
            [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 4.0},
                {"speaker": "SPEAKER_01", "start_sec": 4.0, "end_sec": 7.0},
            ],
            [{"start_sec": 3.0, "end_sec": 5.0}],
        ),
    )
    p2 = AudioWorkerResponse.model_validate(r2)
    assert p2.status == "COMPLETED"
    assert p2.results["speaker_count"] == 2
    assert p2.results["total_speech_duration_sec"] == 7.0
    assert p2.results["total_overlap_duration_sec"] == 2.0
    assert _sha256_file(audio) == sha


def test_silent_empty_output_succeeds(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 5.0)
    audio = tmp_path / "silence.wav"
    sha = _write_wav(audio, 5.0)
    r = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        pipeline_loader=_ok_loader,
        pipeline_runner=_ok_runner,
        output_extractor=lambda _o: ([], [], []),
    )
    p = AudioWorkerResponse.model_validate(r)
    assert p.status == "COMPLETED"
    assert p.results["speaker_count"] == 0
    assert p.results["total_speech_duration_sec"] == 0.0


def test_duration_resource_limit(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 400.0)
    audio = tmp_path / "long.wav"
    sha = _write_wav(audio, 1.0)
    r = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        max_duration_sec=300.0,
    )
    p = AudioWorkerResponse.model_validate(r)
    assert p.status == "RESOURCE_LIMIT"
    assert p.failure_code == "DURATION_EXCEEDS_WORKER_LIMIT"


def test_rejects_forced_speaker_count_constraints(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 5.0)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio, 5.0)
    for opt in ("num_speakers", "min_speakers", "max_speakers"):
        r = community1_worker.run_community1_request(
            _base_req(audio, sha, options={opt: 2}),
            repo_root=tmp_path,
        )
        p = AudioWorkerResponse.model_validate(r)
        assert p.status == "FAILED"
        assert p.failure_code == "INVALID_SPEAKER_CONSTRAINT"


def test_audio_sha_mismatch_and_invalid_audio(tmp_path, monkeypatch):
    audio = tmp_path / "a.wav"
    _write_wav(audio, 2.0)
    r1 = community1_worker.run_community1_request(
        _base_req(audio, "0" * 64), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r1).failure_code == "AUDIO_SHA256_MISMATCH"

    def _boom(_p):
        raise ValueError("bad wav header")

    monkeypatch.setattr(wc, "load_audio_mono_16k", _boom)
    r2 = community1_worker.run_community1_request(
        _base_req(audio, _sha256_file(audio)), repo_root=tmp_path
    )
    assert AudioWorkerResponse.model_validate(r2).failure_code == "INVALID_AUDIO"


def test_invalid_timestamps_and_overlapping_exclusive_rejected(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 10.0)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio, 10.0)

    r_bad_order = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        pipeline_loader=_ok_loader,
        pipeline_runner=_ok_runner,
        output_extractor=lambda _o: (
            [{"speaker": "SPEAKER_00", "start_sec": 5.0, "end_sec": 2.0}],
            [],
            [],
        ),
    )
    assert AudioWorkerResponse.model_validate(r_bad_order).failure_code == "INVALID_DIARIZATION_OUTPUT"

    r_excl_ov = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
        pipeline_loader=_ok_loader,
        pipeline_runner=_ok_runner,
        output_extractor=lambda _o: (
            [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0},
                {"speaker": "SPEAKER_01", "start_sec": 3.0, "end_sec": 7.0},
            ],
            [
                {"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 5.0},
                {"speaker": "SPEAKER_01", "start_sec": 4.0, "end_sec": 7.0},
            ],
            [],
        ),
    )
    assert AudioWorkerResponse.model_validate(r_excl_ov).failure_code == "INVALID_DIARIZATION_OUTPUT"


def test_missing_checkpoint_manifest_no_fallback(tmp_path, monkeypatch):
    _mock_audio(monkeypatch, 5.0)
    audio = tmp_path / "a.wav"
    sha = _write_wav(audio, 5.0)
    r = community1_worker.run_community1_request(
        _base_req(audio, sha),
        repo_root=tmp_path,
    )
    p = AudioWorkerResponse.model_validate(r)
    assert p.status == "UNAVAILABLE"
    assert p.failure_code == "CHECKPOINT_ASSET_MISSING"


def test_conversion_manifest_validation_rejects_bad_manifest(tmp_path):
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    mp = safe_dir / "conversion_manifest.json"
    mp.write_text(
        json.dumps(
            {
                "source_repo": c1_loader.REPO_ID,
                "source_revision": c1_loader.PINNED_REVISION,
                "all_validations_passed": False,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="all_validations_passed"):
        c1_loader.verify_and_load_conversion_manifest(safe_dir)

    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        c1_loader.verify_and_load_conversion_manifest(safe_dir, expected_manifest_sha256="0" * 64)


def test_source_has_no_torch_load_or_pickle_or_from_pretrained():
    for fname in ("community1_safe_loader.py", "community1_worker.py"):
        src = (WORKERS_DIR / fname).read_text(encoding="utf-8")
        # Ignore comment/docstring lines mentioning them negatively
        code_lines = [
            ln.strip()
            for ln in src.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("-")
        ]
        code = "\n".join(code_lines)
        assert "torch.load(" not in code
        assert "pickle.load(" not in code
        assert "from_pretrained(" not in code
        assert "weights_only=False" not in code
