"""
M8C.6F.5F.2B — Isolated unit tests for bounded inter-worker memory recovery
and structured resource telemetry.

Zero real AI models, zero DB/S3/network calls. Uses mocked RAM providers
and short test polling intervals while asserting production defaults remain
3.0 GiB / 10.0s / 0.5s.
"""
from __future__ import annotations

import hashlib
import sys
import threading
import wave
from pathlib import Path

import pytest

from app.core.config import settings
from app.services.audio.subprocess_runner import (
    _PROCESS_LOCAL_AUDIO_LOCK,
    WorkerSpec,
    run_audio_worker,
)
from app.services.audio.worker_contracts import AudioWorkerRequest

GIB = 1024 * 1024 * 1024

_OK_WORKER = """
import argparse, json, pathlib
ap = argparse.ArgumentParser()
ap.add_argument("--request", required=True)
ap.add_argument("--response", required=True)
a = ap.parse_args()
req = json.loads(pathlib.Path(a.request).read_text(encoding="utf-8"))
resp = {
    "schema_version": "audio_worker.v1",
    "job_id": req["job_id"],
    "case_id": req["case_id"],
    "evidence_id": req["evidence_id"],
    "worker_type": req["worker_type"],
    "input_audio_sha256": req["audio_sha256"],
    "status": "COMPLETED",
    "model_provenance": "fine_tuned",
    "execution_ms": 5.0,
    "results": {"detected_language": "en", "full_transcript": "ok", "segments": []},
    "warnings": [],
    "failure_code": None,
    "failure_message": None,
}
pathlib.Path(a.response).write_text(json.dumps(resp), encoding="utf-8")
"""


def _setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rec_timeout: float = 0.25, poll: float = 0.02):
    wc_root = tmp_path / "wc"
    wc_root.mkdir(parents=True, exist_ok=True)
    audio = wc_root / "a.wav"
    with wave.open(str(audio), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * 1600)
    sha = hashlib.sha256(audio.read_bytes()).hexdigest().upper()
    script = tmp_path / "ok.py"
    script.write_text(_OK_WORKER, encoding="utf-8")

    monkeypatch.setattr(settings, "AUDIO_RUNTIME_PYTHON", sys.executable)
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    monkeypatch.setattr(settings, "AUDIO_MEMORY_RECOVERY_TIMEOUT_SEC", rec_timeout)
    monkeypatch.setattr(settings, "AUDIO_MEMORY_POLL_INTERVAL_SEC", poll)

    reg = {
        "whisper": WorkerSpec(
            worker_type="whisper",
            script_path=script,
            runtime_setting_attr="AUDIO_RUNTIME_PYTHON",
            default_timeout_sec=5.0,
        )
    }
    return wc_root, audio, sha, reg


def _req(audio: Path, sha: str, timeout_sec: float = 5.0) -> AudioWorkerRequest:
    return AudioWorkerRequest(
        job_id="j-mem",
        case_id="c-mem",
        evidence_id="e-mem",
        worker_type="whisper",
        audio_path=str(audio),
        audio_sha256=sha,
        model_id="openai/whisper-small",
        runtime_config={"device": "cpu", "cpu_threads": 2, "timeout_sec": timeout_sec},
    )


def test_defaults_preserved():
    assert settings.AUDIO_MEMORY_RECOVERY_TIMEOUT_SEC == 10.0
    assert settings.AUDIO_MEMORY_POLL_INTERVAL_SEC == 0.5
    default_req = AudioWorkerRequest(
        job_id="j", case_id="c", evidence_id="e", worker_type="whisper",
        audio_path="a.wav", audio_sha256="A" * 64, model_id="m",
    )
    assert default_req.runtime_config.min_available_ram_bytes == 3 * GIB


def test_sufficient_ram_executes_immediately(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch)
    res = run_audio_worker(
        _req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=reg,
        ram_bytes_provider=lambda: 4 * GIB,
    )
    assert res.status == "COMPLETED"
    t = res.resource_telemetry
    assert t is not None
    assert t["poll_attempts"] == 1
    assert t["threshold_satisfied"] is True
    assert t["subprocess_launched"] is True
    assert t["ram_before_check_bytes"] == 4 * GIB
    assert t["ram_after_completion_bytes"] == 4 * GIB


def test_initially_insufficient_ram_recovers_and_succeeds(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch, rec_timeout=1.0, poll=0.02)
    readings = iter([int(2.9 * GIB), int(2.95 * GIB), int(3.2 * GIB), int(3.1 * GIB)])
    res = run_audio_worker(
        _req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=reg,
        ram_bytes_provider=lambda: next(readings, int(3.1 * GIB)),
    )
    assert res.status == "COMPLETED"
    t = res.resource_telemetry
    assert t["poll_attempts"] == 3
    assert t["threshold_satisfied"] is True
    assert t["subprocess_launched"] is True
    assert t["ram_before_check_bytes"] == int(2.9 * GIB)
    assert t["ram_before_launch_bytes"] == int(3.2 * GIB)


def test_ram_stays_insufficient_returns_resource_limit_and_releases_lock(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch, rec_timeout=0.08, poll=0.02)
    res = run_audio_worker(
        _req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=reg,
        ram_bytes_provider=lambda: int(2.5 * GIB),
    )
    assert res.status == "RESOURCE_LIMIT"
    assert res.failure_code == "INSUFFICIENT_RAM"
    assert res.resource_telemetry["subprocess_launched"] is False
    assert res.resource_telemetry["threshold_satisfied"] is False
    assert res.resource_telemetry["poll_attempts"] >= 2
    assert _PROCESS_LOCAL_AUDIO_LOCK.acquire(blocking=False)
    _PROCESS_LOCAL_AUDIO_LOCK.release()


def test_os_ram_check_failure(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch)

    def _boom():
        raise OSError("kernel error")

    res = run_audio_worker(
        _req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=reg,
        ram_bytes_provider=_boom,
    )
    assert res.status == "RESOURCE_LIMIT"
    assert res.failure_code == "RAM_CHECK_FAILED"
    assert res.resource_telemetry["subprocess_launched"] is False
    assert res.resource_telemetry["ram_before_check_bytes"] is None


def test_cancellation_during_memory_recovery_releases_lock(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch, rec_timeout=2.0, poll=0.02)
    cancel = threading.Event()
    timer = threading.Timer(0.05, cancel.set)
    timer.start()
    try:
        res = run_audio_worker(
            _req(audio, sha),
            working_copy_root=wc_root,
            worker_registry=reg,
            ram_bytes_provider=lambda: int(2.0 * GIB),
            cancel_event=cancel,
        )
    finally:
        timer.cancel()
    assert res.status == "CANCELLED"
    assert res.failure_code == "JOB_CANCELLED"
    assert res.resource_telemetry["subprocess_launched"] is False
    assert _PROCESS_LOCAL_AUDIO_LOCK.acquire(blocking=False)
    _PROCESS_LOCAL_AUDIO_LOCK.release()


def test_overall_timeout_during_memory_recovery_returns_timeout(tmp_path, monkeypatch):
    wc_root, audio, sha, reg = _setup(tmp_path, monkeypatch, rec_timeout=5.0, poll=0.02)
    res = run_audio_worker(
        _req(audio, sha, timeout_sec=0.08),
        working_copy_root=wc_root,
        worker_registry=reg,
        ram_bytes_provider=lambda: int(2.0 * GIB),
    )
    assert res.status == "TIMEOUT"
    assert res.failure_code == "WORKER_TIMEOUT"
    assert res.resource_telemetry["subprocess_launched"] is False
