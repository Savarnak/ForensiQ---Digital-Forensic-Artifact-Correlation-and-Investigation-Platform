"""
M8C.6F.2 — Comprehensive isolated unit tests for AudioWorkerRequest/Response
and the secure subprocess runner using tiny synthetic Python worker scripts.

Zero real ML models, zero DB/S3/network calls, mocked RAM checks.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict

import pytest
from pydantic import ValidationError

from app.core.config import settings
from app.services.audio.subprocess_runner import (
    FORBIDDEN_ENV_KEYS,
    MAX_RESPONSE_JSON_BYTES,
    WorkerSpec,
    build_minimal_worker_env,
    run_audio_worker,
)
from app.services.audio.worker_contracts import (
    WORKER_SCHEMA_VERSION,
    AudioWorkerRequest,
    AudioWorkerResponse,
)

ENOUGH_RAM = 4 * 1024 * 1024 * 1024  # 4 GiB


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def _make_audio(root: Path, name: str = "sample.wav", content: bytes = b"RIFFfakewave") -> tuple[Path, str]:
    root.mkdir(parents=True, exist_ok=True)
    p = root / name
    p.write_bytes(content)
    return p, _sha256_bytes(content)


def _write_worker(tmp_path: Path, name: str, code: str) -> Path:
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    return p


def _make_req(audio_path: Path, audio_sha: str, worker_type: str = "whisper", **overrides) -> AudioWorkerRequest:
    base = {
        "schema_version": WORKER_SCHEMA_VERSION,
        "job_id": "job-1",
        "case_id": "case-1",
        "evidence_id": "ev-1",
        "worker_type": worker_type,
        "audio_path": str(audio_path),
        "audio_sha256": audio_sha,
        "model_id": "openai/whisper-small",
        "runtime_config": {"device": "cpu", "cpu_threads": 2, "timeout_sec": 5.0},
        "options": {},
    }
    base.update(overrides)
    return AudioWorkerRequest.model_validate(base)


def _registry(worker_type: str, script: Path, runtime_attr: str = "AUDIO_RUNTIME_PYTHON") -> Dict[str, WorkerSpec]:
    return {
        worker_type: WorkerSpec(
            worker_type=worker_type,  # type: ignore[arg-type]
            script_path=script,
            runtime_setting_attr=runtime_attr,
            default_timeout_sec=5.0,
        )
    }


def _configure_runtime(monkeypatch: pytest.MonkeyPatch, enabled: bool = True):
    monkeypatch.setattr(settings, "AUDIO_RUNTIME_PYTHON", sys.executable)
    monkeypatch.setattr(settings, "AUDIO_DIARIZATION_RUNTIME_PYTHON", sys.executable)
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", enabled)


_OK_WORKER = """
import argparse, json, os, pathlib
ap = argparse.ArgumentParser()
ap.add_argument("--request", required=True)
ap.add_argument("--response", required=True)
args = ap.parse_args()
req = json.loads(pathlib.Path(args.request).read_text(encoding="utf-8"))
resp = {
    "schema_version": "audio_worker.v1",
    "job_id": req["job_id"],
    "case_id": req["case_id"],
    "evidence_id": req["evidence_id"],
    "worker_type": req["worker_type"],
    "input_audio_sha256": req["audio_sha256"],
    "status": "COMPLETED",
    "model_provenance": "fine_tuned",
    "execution_ms": 12.5,
    "results": {
        "detected_language": "en",
        "language_probability": 0.99,
        "full_transcript": "hello world",
        "segments": [{"start_sec": 0.0, "end_sec": 1.0, "text": "hello world"}],
    },
    "warnings": [],
    "failure_code": None,
    "failure_message": None,
}
pathlib.Path(args.response).write_text(json.dumps(resp), encoding="utf-8")
"""


def test_01_successful_structured_response(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "COMPLETED"
    assert res.results["full_transcript"] == "hello world"
    assert res.input_audio_sha256 == sha


def test_02_missing_runtime_executable(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "AUDIO_RUNTIME_PYTHON", str(tmp_path / "missing_python.exe"))
    monkeypatch.setattr(settings, "AUDIO_SUBPROCESS_INTEGRATION_ENABLED", True)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "UNAVAILABLE"
    assert res.failure_code == "RUNTIME_EXECUTABLE_MISSING"


def test_03_missing_worker_script(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", tmp_path / "nonexistent.py"),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "UNAVAILABLE"
    assert res.failure_code == "WORKER_SCRIPT_MISSING"


def test_04_invalid_request_schema(tmp_path):
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    with pytest.raises(ValidationError):
        AudioWorkerRequest.model_validate({"schema_version": "bad", "unexpected": 1})
    with pytest.raises(ValidationError):
        _make_req(audio, "not-a-sha256")
    with pytest.raises(ValidationError):
        _make_req(audio, sha, runtime_config={"timeout_sec": float("nan")})
    with pytest.raises(ValidationError):
        _make_req(audio, sha, extra_field="forbidden")


def test_05_invalid_response_schema(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(
        tmp_path,
        "bad_schema.py",
        "import argparse, json, pathlib\nap=argparse.ArgumentParser(); ap.add_argument('--request'); ap.add_argument('--response'); a=ap.parse_args()\npathlib.Path(a.response).write_text(json.dumps({'foo':'bar'}), encoding='utf-8')",
    )
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "INVALID_RESPONSE_SCHEMA"


def test_06_mismatched_job_or_evidence_id(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    code = _OK_WORKER.replace('req["job_id"]', '"wrong-job"')
    script = _write_worker(tmp_path, "mismatch.py", code)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "RESPONSE_IDENTITY_MISMATCH"


def test_07_mismatched_audio_sha256(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, _ = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(audio, "0" * 64),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "AUDIO_SHA256_MISMATCH"


def test_08_worker_nonzero_exit(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "fail.py", "import sys; sys.stderr.write('boom'); sys.exit(3)")
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "WORKER_NONZERO_EXIT"
    assert "boom" in (res.failure_message or "")


def test_09_worker_timeout(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "slow.py", "import time; time.sleep(10)")
    res = run_audio_worker(
        _make_req(audio, sha, runtime_config={"timeout_sec": 0.3}),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "TIMEOUT"
    assert res.failure_code == "WORKER_TIMEOUT"


def test_10_cancellation_and_cleanup(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "slow.py", "import time; time.sleep(10)")
    cancel = threading.Event()
    timer = threading.Timer(0.2, cancel.set)
    timer.start()
    try:
        res = run_audio_worker(
            _make_req(audio, sha, runtime_config={"timeout_sec": 5.0}),
            working_copy_root=wc_root,
            worker_registry=_registry("whisper", script),
            ram_bytes_provider=lambda: ENOUGH_RAM,
            cancel_event=cancel,
        )
    finally:
        timer.cancel()
    assert res.status == "CANCELLED"
    assert res.failure_code == "JOB_CANCELLED"


def test_11_malformed_and_oversized_output(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    bad = _write_worker(
        tmp_path,
        "malformed.py",
        "import argparse, pathlib\nap=argparse.ArgumentParser(); ap.add_argument('--request'); ap.add_argument('--response'); a=ap.parse_args()\npathlib.Path(a.response).write_text('{not json', encoding='utf-8')",
    )
    r1 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", bad),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert r1.status == "FAILED" and r1.failure_code == "INVALID_RESPONSE_SCHEMA"

    big = _write_worker(
        tmp_path,
        "oversized.py",
        f"import argparse, pathlib\nap=argparse.ArgumentParser(); ap.add_argument('--request'); ap.add_argument('--response'); a=ap.parse_args()\npathlib.Path(a.response).write_bytes(b'x' * ({MAX_RESPONSE_JSON_BYTES} + 10))",
    )
    r2 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", big),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert r2.status == "FAILED" and r2.failure_code == "RESPONSE_TOO_LARGE"


def test_12_excessive_stdout_stderr_bounded(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    code = "import sys\nsys.stdout.write('A' * 200000)\nsys.stderr.write('B' * 200000)\n" + _OK_WORKER
    script = _write_worker(tmp_path, "noisy.py", code)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "COMPLETED"
    assert any("stdout" in w for w in res.warnings)
    assert any("stderr" in w for w in res.warnings)


def test_13_secret_env_vars_excluded(tmp_path):
    fake_parent = {
        "PATH": os.environ.get("PATH", ""),
        "DATABASE_URL": "postgresql://secret",
        "S3_SECRET_ACCESS_KEY": "super-secret",
        "JWT_SECRET_KEY": "jwt-secret",
        "GEMINI_API_KEY": "gem-secret",
        "HF_TOKEN": "hf_secret",
        "PYTHONPATH": "/evil",
        "PYTHONHOME": "/evil",
    }
    env = build_minimal_worker_env(tmp_path, cpu_threads=2, base_env=fake_parent)
    for forbidden in FORBIDDEN_ENV_KEYS:
        assert forbidden not in env
    assert env["HF_HUB_OFFLINE"] == "1"
    assert env["TRANSFORMERS_OFFLINE"] == "1"
    assert env["TORCH_FORCE_WEIGHTS_ONLY_LOAD"] == "1"
    assert env["OMP_NUM_THREADS"] == "2"
    assert env["CUDA_VISIBLE_DEVICES"] == ""


def test_14_working_copy_path_traversal_rejected(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    wc_root.mkdir()
    outside = tmp_path / "outside.wav"
    outside.write_bytes(b"secret")
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(outside, _sha256_bytes(b"secret")),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "PATH_TRAVERSAL_REJECTED"


def test_15_symlink_rejected_if_supported(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    wc_root.mkdir()
    target = tmp_path / "target.wav"
    target.write_bytes(b"audio")
    link = wc_root / "link.wav"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host.")
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(link, _sha256_bytes(b"audio")),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "SYMLINK_REJECTED"


def test_16_insufficient_available_ram(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    monkeypatch.setattr(settings, "AUDIO_MEMORY_RECOVERY_TIMEOUT_SEC", 0.05)
    monkeypatch.setattr(settings, "AUDIO_MEMORY_POLL_INTERVAL_SEC", 0.02)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: 512 * 1024 * 1024,  # 0.5 GiB
    )
    assert res.status == "RESOURCE_LIMIT"
    assert res.failure_code == "INSUFFICIENT_RAM"


def test_17_sequential_execution_under_concurrency(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    slow = _write_worker(tmp_path, "sleep_ok.py", "import time; time.sleep(0.5)\n" + _OK_WORKER)
    results = []

    def _run():
        results.append(
            run_audio_worker(
                _make_req(audio, sha),
                working_copy_root=wc_root,
                worker_registry=_registry("whisper", slow),
                ram_bytes_provider=lambda: ENOUGH_RAM,
                queue_wait_sec=0.1,
            )
        )

    t1 = threading.Thread(target=_run)
    t2 = threading.Thread(target=_run)
    t1.start()
    time.sleep(0.05)
    t2.start()
    t1.join()
    t2.join()
    statuses = sorted(r.status for r in results)
    assert statuses == ["COMPLETED", "RESOURCE_LIMIT"]


def test_18_lock_released_after_failure(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    fail = _write_worker(tmp_path, "fail.py", "import sys; sys.exit(1)")
    ok = _write_worker(tmp_path, "ok.py", _OK_WORKER)

    r1 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", fail),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert r1.status == "FAILED"
    r2 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", ok),
        ram_bytes_provider=lambda: ENOUGH_RAM,
        queue_wait_sec=0.2,
    )
    assert r2.status == "COMPLETED"


def test_19_temp_dir_cleaned_up(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    before = set(Path(tempfile.gettempdir()).glob("forensiq_audio_whisper_*"))
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    after = set(Path(tempfile.gettempdir()).glob("forensiq_audio_whisper_*"))
    assert res.status == "COMPLETED"
    assert after == before


def test_20_input_audio_unchanged(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    tamper = _write_worker(
        tmp_path,
        "tamper.py",
        "import argparse, json, pathlib\nap=argparse.ArgumentParser(); ap.add_argument('--request'); ap.add_argument('--response'); a=ap.parse_args()\nreq=json.loads(pathlib.Path(a.request).read_text())\npathlib.Path(req['audio_path']).write_bytes(b'CORRUPTED')\n" + _OK_WORKER,
    )
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", tamper),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "FAILED"
    assert res.failure_code == "INPUT_MODIFIED_DURING_EXECUTION"


def test_21_integration_disabled_behavior(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch, enabled=False)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)
    script = _write_worker(tmp_path, "ok.py", _OK_WORKER)
    res = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", script),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert res.status == "UNAVAILABLE"
    assert res.failure_code == "INTEGRATION_DISABLED"


def test_22_isolated_writable_runtime_dirs(tmp_path):
    env = build_minimal_worker_env(tmp_path, cpu_threads=2, base_env={"PATH": os.environ.get("PATH", ""), "HOME": "/real/home"})
    for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "MPLCONFIGDIR", "HF_HOME", "TORCH_HOME", "XDG_CACHE_HOME"):
        val = Path(env[key])
        assert val.is_dir()
        assert str(tmp_path) in str(val)
    assert env["HOME"] != "/real/home"


def test_23_nonzero_exit_preserves_structured_response_and_fatal_traceback(tmp_path, monkeypatch):
    _configure_runtime(monkeypatch)
    wc_root = tmp_path / "wc"
    audio, sha = _make_audio(wc_root)

    # Case A: worker writes structured FAILED response.json and exits 1 with noisy warning on stderr
    structured_fail = _write_worker(
        tmp_path,
        "struct_fail.py",
        """
import argparse, json, pathlib, sys
sys.stderr.write("Matplotlib created a temporary cache directory...\\n")
ap = argparse.ArgumentParser()
ap.add_argument("--request", required=True)
ap.add_argument("--response", required=True)
args = ap.parse_args()
req = json.loads(pathlib.Path(args.request).read_text(encoding="utf-8"))
resp = {
    "schema_version": "audio_worker.v1",
    "job_id": req["job_id"],
    "case_id": req["case_id"],
    "evidence_id": req["evidence_id"],
    "worker_type": req["worker_type"],
    "input_audio_sha256": req["audio_sha256"],
    "status": "FAILED",
    "model_provenance": "pretrained",
    "execution_ms": 5.0,
    "results": None,
    "warnings": [],
    "failure_code": "MODEL_INTEGRITY_FAILED",
    "failure_message": "Specific manifest mismatch detail",
}
pathlib.Path(args.response).write_text(json.dumps(resp), encoding="utf-8")
sys.exit(1)
""",
    )
    r1 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", structured_fail),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert r1.status == "FAILED"
    assert r1.failure_code == "MODEL_INTEGRITY_FAILED"
    assert "Specific manifest mismatch detail" in (r1.failure_message or "")

    # Case B: worker crashes without response.json after a long nonfatal warning -> traceback preserved
    crash_fail = _write_worker(
        tmp_path,
        "crash_fail.py",
        "import sys\nsys.stderr.write('Matplotlib warning ' + 'x'*1000 + '\\n')\nraise RuntimeError('real fatal error')\n",
    )
    r2 = run_audio_worker(
        _make_req(audio, sha),
        working_copy_root=wc_root,
        worker_registry=_registry("whisper", crash_fail),
        ram_bytes_provider=lambda: ENOUGH_RAM,
    )
    assert r2.status == "FAILED"
    assert r2.failure_code == "WORKER_NONZERO_EXIT"
    assert "RuntimeError: real fatal error" in (r2.failure_message or "")
