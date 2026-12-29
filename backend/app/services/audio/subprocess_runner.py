"""
M8C.6F.2 — Secure, bounded subprocess runner for isolated audio ML workers.

Security & concurrency notes:
- Subprocess separation and minimal environment filtering are defense-in-depth
  controls; they are NOT equivalent to an OS-level security sandbox or enforced
  network isolation.
- Concurrency serialization uses a process-local threading.Semaphore(1). It
  prevents concurrent Whisper/AST/Community-1 execution within ONE FastAPI
  process; it does NOT provide cross-process locking across multiple workers
  or containers.
- Zero database writes, zero S3 access, zero shell=True interpolation, and
  zero silent fallbacks.
"""
from __future__ import annotations

import asyncio
import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from pydantic import ValidationError

from app.core.config import PROJECT_ROOT, settings
from app.services.audio.worker_contracts import (
    WORKER_SCHEMA_VERSION,
    AudioWorkerRequest,
    AudioWorkerResponse,
    WorkerType,
)

# ---------------------------------------------------------------------------
# Limits & static worker registry
# ---------------------------------------------------------------------------

MAX_REQUEST_JSON_BYTES = 256 * 1024       # 256 KiB
MAX_RESPONSE_JSON_BYTES = 8 * 1024 * 1024 # 8 MiB
MAX_STREAM_CAPTURE_BYTES = 64 * 1024      # 64 KiB per stream (stdout / stderr)
DEFAULT_QUEUE_WAIT_SEC = 5.0
DEFAULT_MAX_AUDIO_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB

WORKERS_DIR = PROJECT_ROOT / "backend" / "workers" / "audio"

_PROCESS_LOCAL_AUDIO_LOCK = threading.Semaphore(1)

# Minimal OS/runtime env keys permitted to pass through from parent process.
_OS_ENV_ALLOWLIST = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "LANG",
    "LC_ALL",
    "TZ",
)

# Keys that MUST NEVER be inherited by worker subprocesses.
FORBIDDEN_ENV_KEYS = frozenset(
    {
        "DATABASE_URL",
        "POSTGRES_PASSWORD",
        "S3_ENDPOINT_URL",
        "S3_BUCKET_NAME",
        "S3_ACCESS_KEY_ID",
        "S3_SECRET_ACCESS_KEY",
        "JWT_SECRET_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GOOGLE_API_KEY",
        "LLM_API_KEY",
        "HF_TOKEN",
        "PYTHONPATH",
        "PYTHONHOME",
    }
)


@dataclass(frozen=True)
class WorkerSpec:
    worker_type: WorkerType
    script_path: Path
    runtime_setting_attr: str
    default_timeout_sec: float


STATIC_WORKER_REGISTRY: Dict[WorkerType, WorkerSpec] = {
    "whisper": WorkerSpec(
        worker_type="whisper",
        script_path=WORKERS_DIR / "whisper_worker.py",
        runtime_setting_attr="AUDIO_RUNTIME_PYTHON",
        default_timeout_sec=300.0,
    ),
    "ast": WorkerSpec(
        worker_type="ast",
        script_path=WORKERS_DIR / "ast_worker.py",
        runtime_setting_attr="AUDIO_RUNTIME_PYTHON",
        default_timeout_sec=180.0,
    ),
    "community1": WorkerSpec(
        worker_type="community1",
        script_path=WORKERS_DIR / "community1_worker.py",
        runtime_setting_attr="AUDIO_DIARIZATION_RUNTIME_PYTHON",
        default_timeout_sec=600.0,
    ),
}


# ---------------------------------------------------------------------------
# System / integrity helpers
# ---------------------------------------------------------------------------

class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def get_available_ram_bytes() -> int:
    if sys.platform == "win32":
        mem = _MemoryStatusEx()
        mem.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            raise RuntimeError("GlobalMemoryStatusEx failed.")
        return int(mem.ullAvailPhys)
    pages = os.sysconf("SC_AVPHYS_PAGES")
    page_size = os.sysconf("SC_PAGE_SIZE")
    return int(pages * page_size)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if file_attrs & reparse_flag:
            return True
    except OSError:
        return True
    return False


def validate_working_copy(
    audio_path_str: str,
    allowed_root: Path,
    expected_sha256: str,
    max_file_bytes: int = DEFAULT_MAX_AUDIO_FILE_BYTES,
) -> Tuple[Optional[Path], Optional[str], Optional[str]]:
    """
    Validates that `audio_path_str` is a regular, non-symlink/non-reparse file
    contained strictly within `allowed_root`, within size limits, and matching
    `expected_sha256`. Returns (resolved_path, failure_code, failure_message).
    """
    try:
        raw_path = Path(audio_path_str)
        root_resolved = allowed_root.resolve(strict=True)
    except OSError as exc:
        return None, "INVALID_WORKING_COPY_ROOT", f"Working-copy root invalid: {exc}"

    if not raw_path.exists():
        return None, "AUDIO_FILE_MISSING", f"Working-copy audio file not found: {raw_path}"

    # Check every path component from raw_path up to root for symlink/reparse escape
    if _is_reparse_or_symlink(raw_path):
        return None, "SYMLINK_REJECTED", "Audio working copy must not be a symlink or reparse point."

    try:
        resolved = raw_path.resolve(strict=True)
        resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return None, "PATH_TRAVERSAL_REJECTED", "Audio path escapes the authorized working-copy root."

    if not resolved.is_file():
        return None, "NOT_REGULAR_FILE", "Audio working copy must be a regular file."

    size_bytes = resolved.stat().st_size
    if size_bytes <= 0:
        return None, "EMPTY_AUDIO_FILE", "Audio working copy is empty."
    if size_bytes > max_file_bytes:
        return (
            None,
            "AUDIO_FILE_TOO_LARGE",
            f"Audio working copy size {size_bytes}B exceeds limit {max_file_bytes}B.",
        )

    actual_sha = sha256_file(resolved)
    if actual_sha != expected_sha256.upper():
        return (
            None,
            "AUDIO_SHA256_MISMATCH",
            f"Pre-execution SHA-256 mismatch: actual={actual_sha} expected={expected_sha256.upper()}",
        )

    return resolved, None, None


def build_minimal_worker_env(
    temp_dir: Path,
    cpu_threads: int = 2,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Constructs a minimal allowlisted environment for worker subprocesses."""
    src = os.environ if base_env is None else base_env
    env: Dict[str, str] = {}
    for key in _OS_ENV_ALLOWLIST:
        if key in src and key not in FORBIDDEN_ENV_KEYS:
            env[key] = src[key]

    tmp_str = str(temp_dir)
    cache_dir = temp_dir / ".cache"
    home_dir = temp_dir / ".home"
    mpl_dir = cache_dir / "matplotlib"
    hf_dir = cache_dir / "hf"
    torch_dir = cache_dir / "torch"
    appdata_dir = home_dir / "AppData" / "Roaming"
    local_appdata_dir = home_dir / "AppData" / "Local"
    for d in (cache_dir, home_dir, mpl_dir, hf_dir, torch_dir, appdata_dir, local_appdata_dir):
        d.mkdir(parents=True, exist_ok=True)
    env["TEMP"] = tmp_str
    env["TMP"] = tmp_str
    env["TMPDIR"] = tmp_str
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["APPDATA"] = str(appdata_dir)
    env["LOCALAPPDATA"] = str(local_appdata_dir)
    env["MPLCONFIGDIR"] = str(mpl_dir)
    env["HF_HOME"] = str(hf_dir)
    env["TORCH_HOME"] = str(torch_dir)
    env["XDG_CACHE_HOME"] = str(cache_dir)
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"
    env["HF_HUB_DISABLE_TELEMETRY"] = "1"
    env["DO_NOT_TRACK"] = "1"
    env["OTEL_SDK_DISABLED"] = "true"
    env["PYANNOTE_METRICS_ENABLED"] = "0"
    env["TORCH_FORCE_WEIGHTS_ONLY_LOAD"] = "1"
    env["OMP_NUM_THREADS"] = str(cpu_threads)
    env["MKL_NUM_THREADS"] = str(cpu_threads)
    env["CUDA_VISIBLE_DEVICES"] = ""
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _bounded_reader(stream: Any, max_bytes: int, sink: List[bytes], truncated_flag: List[bool]) -> None:
    """Reads a pipe incrementally, keeping at most `max_bytes` while draining excess."""
    kept = 0
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if kept < max_bytes:
                take = min(len(chunk), max_bytes - kept)
                sink.append(chunk[:take])
                kept += take
                if take < len(chunk):
                    truncated_flag[0] = True
            else:
                truncated_flag[0] = True
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminates a subprocess and its children where supported."""
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                shell=False,
                check=False,
            )
        except Exception:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def _extract_fatal_stderr_summary(stderr_chunks: List[bytes], max_chars: int = 800) -> str:
    """Extracts the most informative final lines of stderr so early warnings never hide fatal exceptions."""
    text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    tb_idx = None
    for i in range(len(lines) - 1, -1, -1):
        if "Traceback (most recent call last):" in lines[i]:
            tb_idx = i
            break
    if tb_idx is not None:
        snippet = " | ".join(lines[tb_idx:])
    else:
        snippet = " | ".join(lines[-6:])
    return snippet[-max_chars:]


def _wait_for_available_ram(
    min_required_bytes: int,
    ram_bytes_provider: Callable[[], int],
    *,
    recovery_timeout_sec: float,
    poll_interval_sec: float,
    overall_deadline: float,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[str, Dict[str, Any], Optional[str]]:
    """
    Checks available RAM and, if insufficient, performs a bounded monotonic wait
    respecting both `cancel_event` and `overall_deadline`.
    Returns (outcome, telemetry, error_detail).
    """
    t_wait_start = time.monotonic()
    recovery_deadline = min(t_wait_start + max(0.0, recovery_timeout_sec), overall_deadline)
    poll_attempts = 0
    ram_before_check: Optional[int] = None
    last_ram: Optional[int] = None

    while True:
        if cancel_event is not None and cancel_event.is_set():
            return (
                "CANCELLED",
                {
                    "min_required_ram_bytes": int(min_required_bytes),
                    "ram_before_check_bytes": ram_before_check,
                    "ram_before_launch_bytes": None,
                    "ram_after_completion_bytes": None,
                    "recovery_wait_ms": round((time.monotonic() - t_wait_start) * 1000.0, 3),
                    "poll_attempts": poll_attempts,
                    "threshold_satisfied": False,
                    "subprocess_launched": False,
                },
                "Job cancelled during memory recovery wait.",
            )

        poll_attempts += 1
        try:
            avail = int(ram_bytes_provider())
        except Exception as exc:
            return (
                "RAM_CHECK_FAILED",
                {
                    "min_required_ram_bytes": int(min_required_bytes),
                    "ram_before_check_bytes": ram_before_check,
                    "ram_before_launch_bytes": None,
                    "ram_after_completion_bytes": None,
                    "recovery_wait_ms": round((time.monotonic() - t_wait_start) * 1000.0, 3),
                    "poll_attempts": poll_attempts,
                    "threshold_satisfied": False,
                    "subprocess_launched": False,
                },
                f"Failed to check available RAM: {exc}",
            )

        if ram_before_check is None:
            ram_before_check = avail
        last_ram = avail

        if avail >= min_required_bytes:
            return (
                "OK",
                {
                    "min_required_ram_bytes": int(min_required_bytes),
                    "ram_before_check_bytes": ram_before_check,
                    "ram_before_launch_bytes": avail,
                    "ram_after_completion_bytes": None,
                    "recovery_wait_ms": round((time.monotonic() - t_wait_start) * 1000.0, 3),
                    "poll_attempts": poll_attempts,
                    "threshold_satisfied": True,
                    "subprocess_launched": False,
                },
                None,
            )

        now = time.monotonic()
        if now >= overall_deadline:
            return (
                "TIMEOUT",
                {
                    "min_required_ram_bytes": int(min_required_bytes),
                    "ram_before_check_bytes": ram_before_check,
                    "ram_before_launch_bytes": None,
                    "ram_after_completion_bytes": None,
                    "recovery_wait_ms": round((now - t_wait_start) * 1000.0, 3),
                    "poll_attempts": poll_attempts,
                    "threshold_satisfied": False,
                    "subprocess_launched": False,
                },
                "Overall timeout expired during memory recovery wait.",
            )
        if now >= recovery_deadline:
            return (
                "INSUFFICIENT_RAM",
                {
                    "min_required_ram_bytes": int(min_required_bytes),
                    "ram_before_check_bytes": ram_before_check,
                    "ram_before_launch_bytes": None,
                    "ram_after_completion_bytes": None,
                    "recovery_wait_ms": round((now - t_wait_start) * 1000.0, 3),
                    "poll_attempts": poll_attempts,
                    "threshold_satisfied": False,
                    "subprocess_launched": False,
                },
                (
                    f"Available RAM {avail / (1024**3):.2f} GiB is below required "
                    f"{min_required_bytes / (1024**3):.2f} GiB after {poll_attempts} checks."
                ),
            )

        sleep_for = min(max(0.01, poll_interval_sec), recovery_deadline - now, overall_deadline - now)
        if cancel_event is not None:
            if cancel_event.wait(timeout=sleep_for):
                continue
        else:
            time.sleep(sleep_for)


def _error_response(
    req: AudioWorkerRequest,
    status: str,
    failure_code: str,
    failure_message: str,
    execution_ms: float = 0.0,
    warnings: Optional[List[str]] = None,
    resource_telemetry: Optional[Dict[str, Any]] = None,
) -> AudioWorkerResponse:
    return AudioWorkerResponse(
        schema_version=WORKER_SCHEMA_VERSION,
        job_id=req.job_id,
        case_id=req.case_id,
        evidence_id=req.evidence_id,
        worker_type=req.worker_type,
        input_audio_sha256=req.audio_sha256,
        status=status,  # type: ignore[arg-type]
        execution_ms=max(0.0, round(execution_ms, 3)),
        results=None,
        warnings=warnings or [],
        failure_code=failure_code,
        failure_message=failure_message[:2000],
        resource_telemetry=resource_telemetry,
    )


# ---------------------------------------------------------------------------
# Public runner API
# ---------------------------------------------------------------------------

def run_audio_worker(
    request: AudioWorkerRequest | Dict[str, Any],
    *,
    working_copy_root: Path,
    worker_registry: Optional[Dict[WorkerType, WorkerSpec]] = None,
    ram_bytes_provider: Callable[[], int] = get_available_ram_bytes,
    queue_wait_sec: float = DEFAULT_QUEUE_WAIT_SEC,
    cancel_event: Optional[threading.Event] = None,
    max_audio_file_bytes: int = DEFAULT_MAX_AUDIO_FILE_BYTES,
    require_integration_enabled: bool = True,
) -> AudioWorkerResponse:
    """
    Executes one validated audio worker request in an isolated, bounded subprocess.

    Concurrency scope: Process-local via `_PROCESS_LOCAL_AUDIO_LOCK`.
    """
    t0 = time.monotonic()

    try:
        req = (
            request
            if isinstance(request, AudioWorkerRequest)
            else AudioWorkerRequest.model_validate(request)
        )
    except ValidationError as exc:
        raise ValueError(f"Invalid AudioWorkerRequest: {exc}") from exc

    if require_integration_enabled and not settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED:
        return _error_response(
            req,
            "UNAVAILABLE",
            "INTEGRATION_DISABLED",
            "AUDIO_SUBPROCESS_INTEGRATION_ENABLED is False; worker execution is disabled.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    registry = worker_registry if worker_registry is not None else STATIC_WORKER_REGISTRY
    spec = registry.get(req.worker_type)
    if spec is None:
        return _error_response(
            req,
            "UNAVAILABLE",
            "WORKER_NOT_REGISTERED",
            f"No static worker registered for '{req.worker_type}'.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    python_exe = Path(getattr(settings, spec.runtime_setting_attr))
    if not python_exe.is_file():
        return _error_response(
            req,
            "UNAVAILABLE",
            "RUNTIME_EXECUTABLE_MISSING",
            f"Worker runtime executable not found: {python_exe}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )
    if not spec.script_path.is_file():
        return _error_response(
            req,
            "UNAVAILABLE",
            "WORKER_SCRIPT_MISSING",
            f"Worker script not found: {spec.script_path}",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # Validate working-copy integrity and path containment BEFORE acquiring lock
    resolved_audio, fail_code, fail_msg = validate_working_copy(
        req.audio_path,
        working_copy_root,
        req.audio_sha256,
        max_file_bytes=max_audio_file_bytes,
    )
    if fail_code is not None or resolved_audio is None:
        return _error_response(
            req,
            "FAILED",
            fail_code or "INVALID_AUDIO",
            fail_msg or "Working-copy validation failed.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    # Serialize heavy audio inference (process-local lock)
    acquired = _PROCESS_LOCAL_AUDIO_LOCK.acquire(timeout=max(0.0, queue_wait_sec))
    if not acquired:
        return _error_response(
            req,
            "RESOURCE_LIMIT",
            "WORKER_BUSY",
            f"Another audio worker is running; queue wait ({queue_wait_sec:.1f}s) exceeded.",
            execution_ms=(time.monotonic() - t0) * 1000.0,
        )

    job_tmp_dir: Optional[Path] = None
    proc: Optional[subprocess.Popen[bytes]] = None
    warnings: List[str] = []

    try:
        timeout_sec = float(req.runtime_config.timeout_sec or spec.default_timeout_sec)
        deadline = t0 + timeout_sec

        # Bounded inter-worker memory recovery wait (preserves 3.0 GiB default)
        ram_outcome, telemetry, ram_err = _wait_for_available_ram(
            req.runtime_config.min_available_ram_bytes,
            ram_bytes_provider,
            recovery_timeout_sec=float(settings.AUDIO_MEMORY_RECOVERY_TIMEOUT_SEC),
            poll_interval_sec=float(settings.AUDIO_MEMORY_POLL_INTERVAL_SEC),
            overall_deadline=deadline,
            cancel_event=cancel_event,
        )
        if ram_outcome == "CANCELLED":
            return _error_response(
                req,
                "CANCELLED",
                "JOB_CANCELLED",
                ram_err or "Job cancelled during memory recovery wait.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
                resource_telemetry=telemetry,
            )
        if ram_outcome == "TIMEOUT":
            return _error_response(
                req,
                "TIMEOUT",
                "WORKER_TIMEOUT",
                ram_err or "Timeout expired during memory recovery wait.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
                resource_telemetry=telemetry,
            )
        if ram_outcome != "OK":
            return _error_response(
                req,
                "RESOURCE_LIMIT",
                ram_outcome,
                ram_err or "Insufficient available RAM.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
                resource_telemetry=telemetry,
            )

        if cancel_event is not None and cancel_event.is_set():
            return _error_response(
                req,
                "CANCELLED",
                "JOB_CANCELLED",
                "Job cancelled before subprocess launch.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
                resource_telemetry=telemetry,
            )

        job_tmp_dir = Path(tempfile.mkdtemp(prefix=f"forensiq_audio_{req.worker_type}_"))
        req_file = job_tmp_dir / "request.json"
        resp_file = job_tmp_dir / "response.json"

        payload = req.model_dump()
        payload["audio_path"] = str(resolved_audio)
        req_bytes = json.dumps(payload).encode("utf-8")
        if len(req_bytes) > MAX_REQUEST_JSON_BYTES:
            return _error_response(
                req,
                "FAILED",
                "REQUEST_TOO_LARGE",
                f"Serialized request {len(req_bytes)}B exceeds {MAX_REQUEST_JSON_BYTES}B.",
                execution_ms=(time.monotonic() - t0) * 1000.0,
            )
        req_file.write_bytes(req_bytes)

        env = build_minimal_worker_env(job_tmp_dir, cpu_threads=req.runtime_config.cpu_threads)
        cmd = [
            str(python_exe),
            "-I",  # isolated Python mode
            str(spec.script_path),
            "--request",
            str(req_file),
            "--response",
            str(resp_file),
        ]

        stdout_chunks: List[bytes] = []
        stderr_chunks: List[bytes] = []
        stdout_trunc = [False]
        stderr_trunc = [False]

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(job_tmp_dir),
            env=env,
            shell=False,
        )
        telemetry["subprocess_launched"] = True

        t_out = threading.Thread(
            target=_bounded_reader,
            args=(proc.stdout, MAX_STREAM_CAPTURE_BYTES, stdout_chunks, stdout_trunc),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_bounded_reader,
            args=(proc.stderr, MAX_STREAM_CAPTURE_BYTES, stderr_chunks, stderr_trunc),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        cancelled = False

        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _terminate_process_tree(proc)
                break
            if resp_file.is_file():
                try:
                    if resp_file.stat().st_size > MAX_RESPONSE_JSON_BYTES:
                        _terminate_process_tree(proc)
                        return _error_response(
                            req,
                            "FAILED",
                            "RESPONSE_TOO_LARGE",
                            f"Worker response exceeded limit {MAX_RESPONSE_JSON_BYTES}B during execution and was terminated.",
                            execution_ms=(time.monotonic() - t0) * 1000.0,
                            warnings=warnings,
                        )
                except OSError:
                    pass
            if time.monotonic() >= deadline:
                timed_out = True
                _terminate_process_tree(proc)
                break
            time.sleep(0.05)

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        if stdout_trunc[0]:
            warnings.append("Worker stdout exceeded capture limit and was truncated.")
        if stderr_trunc[0]:
            warnings.append("Worker stderr exceeded capture limit and was truncated.")

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        try:
            telemetry["ram_after_completion_bytes"] = int(ram_bytes_provider())
        except Exception:
            telemetry["ram_after_completion_bytes"] = None

        if cancelled:
            return _error_response(
                req,
                "CANCELLED",
                "JOB_CANCELLED",
                "Worker subprocess was cancelled and terminated.",
                execution_ms=elapsed_ms,
                warnings=warnings,
                resource_telemetry=telemetry,
            )

        if timed_out:
            return _error_response(
                req,
                "TIMEOUT",
                "WORKER_TIMEOUT",
                f"Worker subprocess exceeded timeout of {timeout_sec:.2f}s and was terminated.",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        # Post-execution input integrity check
        post_sha = sha256_file(resolved_audio)
        if post_sha != req.audio_sha256.upper():
            return _error_response(
                req,
                "FAILED",
                "INPUT_MODIFIED_DURING_EXECUTION",
                f"Audio working copy SHA-256 changed during execution: {post_sha}",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        if proc.returncode != 0:
            # Prefer a valid, identity-matched structured response.json from the worker
            # over stderr warnings (workers exit 1 after writing structured FAILED responses).
            if resp_file.is_file() and resp_file.stat().st_size <= MAX_RESPONSE_JSON_BYTES:
                try:
                    raw_json = json.loads(resp_file.read_text(encoding="utf-8"))
                    parsed_err = AudioWorkerResponse.model_validate(raw_json)
                    if (
                        parsed_err.job_id == req.job_id
                        and parsed_err.case_id == req.case_id
                        and parsed_err.evidence_id == req.evidence_id
                        and parsed_err.worker_type == req.worker_type
                        and parsed_err.input_audio_sha256 == req.audio_sha256.upper()
                        and parsed_err.status != "COMPLETED"
                    ):
                        if warnings:
                            parsed_err.warnings = list(parsed_err.warnings) + warnings
                        return parsed_err
                except Exception:
                    pass
            stderr_summary = _extract_fatal_stderr_summary(stderr_chunks)
            return _error_response(
                req,
                "FAILED",
                "WORKER_NONZERO_EXIT",
                f"Worker exited with code {proc.returncode}. {stderr_summary}".strip(),
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        if not resp_file.is_file():
            return _error_response(
                req,
                "FAILED",
                "RESPONSE_FILE_MISSING",
                "Worker exited 0 without writing response.json.",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        resp_size = resp_file.stat().st_size
        if resp_size > MAX_RESPONSE_JSON_BYTES:
            return _error_response(
                req,
                "FAILED",
                "RESPONSE_TOO_LARGE",
                f"Worker response {resp_size}B exceeds limit {MAX_RESPONSE_JSON_BYTES}B.",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        try:
            raw_json = json.loads(resp_file.read_text(encoding="utf-8"))
            parsed = AudioWorkerResponse.model_validate(raw_json)
        except Exception as exc:
            return _error_response(
                req,
                "FAILED",
                "INVALID_RESPONSE_SCHEMA",
                f"Worker response failed JSON/schema validation: {exc}",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        # Correlation / identity verification against original request
        if (
            parsed.job_id != req.job_id
            or parsed.case_id != req.case_id
            or parsed.evidence_id != req.evidence_id
            or parsed.worker_type != req.worker_type
            or parsed.input_audio_sha256 != req.audio_sha256.upper()
        ):
            return _error_response(
                req,
                "FAILED",
                "RESPONSE_IDENTITY_MISMATCH",
                "Worker response identifiers or input_audio_sha256 do not match request.",
                execution_ms=elapsed_ms,
                warnings=warnings,
            )

        if warnings:
            parsed.warnings = list(parsed.warnings) + warnings
        parsed.resource_telemetry = telemetry
        return parsed

    finally:
        if proc is not None and proc.poll() is None:
            _terminate_process_tree(proc)
        if job_tmp_dir is not None and job_tmp_dir.exists():
            shutil.rmtree(job_tmp_dir, ignore_errors=True)
        _PROCESS_LOCAL_AUDIO_LOCK.release()


async def run_audio_worker_async(
    request: AudioWorkerRequest | Dict[str, Any],
    **kwargs: Any,
) -> AudioWorkerResponse:
    """Async wrapper that propagates asyncio cancellation into worker termination."""
    cancel_event = kwargs.pop("cancel_event", None) or threading.Event()
    task = asyncio.create_task(
        asyncio.to_thread(run_audio_worker, request, cancel_event=cancel_event, **kwargs)
    )
    try:
        return await task
    except asyncio.CancelledError:
        cancel_event.set()
        try:
            await asyncio.shield(asyncio.wait_for(task, timeout=6.0))
        except Exception:
            pass
        raise
