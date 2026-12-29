"""
M8C.6F.5B — Reusable sequential audio worker orchestration adapter.

Design & security guarantees:
- Coordinates isolated Whisper -> Community-1 -> AST workers via
  `run_audio_worker_async()` and `STATIC_WORKER_REGISTRY`.
- ZERO ML imports (torch/transformers/pyannote), ZERO in-process inference,
  ZERO DB writes, ZERO S3 access, ZERO silent pretrained fallbacks.
- Concurrency scope: dedicated process-local `_PROCESS_LOCAL_JOB_LOCK`
  (`threading.Semaphore(1)` acquired off the event loop via `asyncio.to_thread`)
  — strictly SEPARATE from `subprocess_runner._PROCESS_LOCAL_AUDIO_LOCK` so
  nested acquisition cannot deadlock. Protects ONE FastAPI process only; it is
  NOT cross-process or distributed locking.
- Does NOT accept checkpoint paths, manifest hashes, or interpreter paths from
  API callers; manifests are resolved strictly from server configuration.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import settings
from app.services.audio.subprocess_runner import (
    DEFAULT_MAX_AUDIO_FILE_BYTES,
    run_audio_worker_async,
    sha256_file,
    validate_working_copy,
)
from app.services.audio.worker_contracts import (
    WORKER_SCHEMA_VERSION,
    AudioWorkerRequest,
    AudioWorkerResponse,
    WorkerStatus,
    WorkerType,
)

ORCHESTRATION_SCHEMA_VERSION = "audio_orchestration.v1"
COMMUNITY_1_MODEL_ID = "pyannote/speaker-diarization-community-1"
COMMUNITY_1_MAX_DURATION_SEC = 300.0  # Precautionary cap (tested to 120s standalone, 30s subprocess)
GENERAL_AUDIO_MAX_DURATION_SEC = 1800.0
DEFAULT_JOB_QUEUE_WAIT_SEC = 5.0
DEFAULT_ORCHESTRATION_TIMEOUT_SEC = 900.0

# Dedicated process-local JOB lock (separate from runner's per-worker semaphore).
_PROCESS_LOCAL_JOB_LOCK = threading.Semaphore(1)

AggregateStatus = Literal["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"]
SpeakerAttribution = Literal[
    "ambiguous_chunk_level",
    "single_candidate_chunk_level",
    "unattributed",
]

EVIDENCE_INTEGRITY_CODES = frozenset(
    {
        "AUDIO_SHA256_MISMATCH",
        "INPUT_MODIFIED_DURING_EXECUTION",
        "AUDIO_FILE_MISSING",
        "PATH_TRAVERSAL_REJECTED",
        "SYMLINK_REJECTED",
        "NOT_REGULAR_FILE",
        "EMPTY_AUDIO_FILE",
        "AUDIO_FILE_TOO_LARGE",
    }
)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------------------
# Contracts
# ---------------------------------------------------------------------------

class AudioOrchestrationRequest(_StrictModel):
    schema_version: Literal["audio_orchestration.v1"] = ORCHESTRATION_SCHEMA_VERSION
    analysis_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    evidence_id: str = Field(min_length=1, max_length=128)
    working_copy_path: str = Field(min_length=1, max_length=1024)
    working_copy_root: str = Field(min_length=1, max_length=1024)
    expected_audio_sha256: str
    duration_sec: float = Field(gt=0.0, le=GENERAL_AUDIO_MAX_DURATION_SEC)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    ast_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    requested_workers: List[WorkerType] = Field(
        default_factory=lambda: ["whisper", "community1", "ast"]
    )
    whisper_timeout_sec: float = Field(default=300.0, gt=0.0, le=3600.0)
    community1_timeout_sec: float = Field(default=600.0, gt=0.0, le=3600.0)
    ast_timeout_sec: float = Field(default=180.0, gt=0.0, le=3600.0)
    orchestration_timeout_sec: float = Field(default=DEFAULT_ORCHESTRATION_TIMEOUT_SEC, gt=0.0, le=7200.0)
    queue_wait_sec: float = Field(default=DEFAULT_JOB_QUEUE_WAIT_SEC, ge=0.0, le=600.0)

    @field_validator("expected_audio_sha256")
    @classmethod
    def _check_sha(cls, v: str) -> str:
        if len(v) != 64 or not all(c in "0123456789abcdefABCDEF" for c in v):
            raise ValueError("expected_audio_sha256 must be a 64-character hex string.")
        return v.upper()

    @field_validator("requested_workers")
    @classmethod
    def _check_requested_workers(cls, v: List[WorkerType]) -> List[WorkerType]:
        if not v:
            raise ValueError("requested_workers must not be empty.")
        order = ("whisper", "community1", "ast")
        uniq = set(v)
        if len(uniq) != len(v):
            raise ValueError("requested_workers must not contain duplicate entries.")
        return [w for w in order if w in uniq]

    @field_validator("duration_sec", "ast_threshold", "whisper_timeout_sec", "community1_timeout_sec", "ast_timeout_sec", "orchestration_timeout_sec", "queue_wait_sec")
    @classmethod
    def _check_finite(cls, v: float) -> float:
        if not math.isfinite(v):
            raise ValueError("Numeric field must be finite.")
        return float(v)


class WorkerOutcomeSummary(_StrictModel):
    worker_type: WorkerType
    job_id: str
    status: WorkerStatus
    model_id: str
    model_revision: Optional[str] = None
    model_provenance: str = "unknown"
    checkpoint_integrity_status: Optional[str] = None
    execution_ms: float = Field(ge=0.0)
    results: Optional[Dict[str, Any]] = None
    warnings: List[str] = Field(default_factory=list)
    failure_code: Optional[str] = None
    failure_message: Optional[str] = None
    resource_telemetry: Optional[Dict[str, Any]] = None


class CandidateSpeakerInterval(_StrictModel):
    speaker: str
    overlap_duration_sec: float = Field(ge=0.0)
    intersections: List[Dict[str, float]] = Field(default_factory=list)


class AlignedTranscriptChunk(_StrictModel):
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    text: str
    timestamp_precision: str = "chunk_level_30s"
    speaker_attribution: SpeakerAttribution
    candidate_speakers: List[CandidateSpeakerInterval] = Field(default_factory=list)


class AudioOrchestrationResponse(_StrictModel):
    schema_version: Literal["audio_orchestration.v1"] = ORCHESTRATION_SCHEMA_VERSION
    analysis_id: str
    case_id: str
    evidence_id: str
    input_audio_sha256: str
    status: AggregateStatus
    integrity_verified: bool
    integrity_failure_code: Optional[str] = None
    integrity_failure_message: Optional[str] = None
    total_execution_ms: float = Field(ge=0.0)
    requested_workers: List[WorkerType] = Field(
        default_factory=lambda: ["whisper", "community1", "ast"]
    )
    unrequested_workers: List[WorkerType] = Field(default_factory=list)
    workers: Dict[str, WorkerOutcomeSummary] = Field(default_factory=dict)
    aligned_transcript_chunks: List[AlignedTranscriptChunk] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    failure_codes: Dict[str, str] = Field(default_factory=dict)
    persistence_note: str = (
        "No database writes performed. Proposed persistence namespace: "
        "AudioAnalysis.signal_metrics['audio_worker_analysis']."
    )


# ---------------------------------------------------------------------------
# Helpers: server-side manifest resolution & pure interval alignment
# ---------------------------------------------------------------------------

def _resolve_server_manifest_sha256(worker_type: WorkerType) -> Optional[str]:
    models_root = Path(settings.AUDIO_MODELS_ROOT)
    mapping = {
        "whisper": models_root / "asr" / "config" / "checkpoint_manifest.json",
        "ast": models_root / "audio_classification" / "config" / "checkpoint_manifest.json",
        "community1": Path(settings.AUDIO_DIARIZATION_SAFE_MODEL_PATH) / "conversion_manifest.json",
    }
    mpath = mapping.get(worker_type)
    if mpath is not None and mpath.is_file():
        try:
            return sha256_file(mpath)
        except OSError:
            return None
    return None


def _union_duration(intervals: List[Tuple[float, float]]) -> float:
    if not intervals:
        return 0.0
    ordered = sorted((s, e) for s, e in intervals if e > s)
    if not ordered:
        return 0.0
    cs, ce = ordered[0]
    total = 0.0
    for s, e in ordered[1:]:
        if s <= ce:
            if e > ce:
                ce = e
        else:
            total += ce - cs
            cs, ce = s, e
    total += ce - cs
    return round(total, 6)


def align_chunks_with_speakers(
    whisper_segments: List[Dict[str, Any]],
    speaker_segments: Optional[List[Dict[str, Any]]],
) -> List[AlignedTranscriptChunk]:
    """
    Pure interval-based alignment between Whisper 30s chunks and Community-1
    anonymous speaker segments.
    - Never assigns individual words/sentences to speakers.
    - Never double-counts overlapping intervals belonging to the same speaker.
    - Marks multi-speaker intersections as 'ambiguous_chunk_level'.
    - Marks single-speaker intersections as 'single_candidate_chunk_level'.
    """
    aligned: List[AlignedTranscriptChunk] = []
    spk_list = speaker_segments or []

    for seg in whisper_segments:
        cs = float(seg["start_sec"])
        ce = float(seg["end_sec"])
        text = str(seg.get("text") or "")

        by_speaker: Dict[str, List[Tuple[float, float]]] = {}
        for sp in spk_list:
            ss = float(sp["start_sec"])
            se = float(sp["end_sec"])
            ov_s = max(cs, ss)
            ov_e = min(ce, se)
            if ov_e > ov_s:
                label = str(sp["speaker"])
                by_speaker.setdefault(label, []).append((round(ov_s, 6), round(ov_e, 6)))

        if not by_speaker:
            attribution: SpeakerAttribution = "unattributed"
            candidates: List[CandidateSpeakerInterval] = []
        else:
            candidates = [
                CandidateSpeakerInterval(
                    speaker=label,
                    overlap_duration_sec=_union_duration(ivs),
                    intersections=[{"start_sec": s, "end_sec": e} for s, e in sorted(ivs)],
                )
                for label, ivs in sorted(by_speaker.items())
            ]
            attribution = (
                "single_candidate_chunk_level"
                if len(candidates) == 1
                else "ambiguous_chunk_level"
            )

        aligned.append(
            AlignedTranscriptChunk(
                start_sec=round(cs, 6),
                end_sec=round(ce, 6),
                text=text,
                timestamp_precision="chunk_level_30s",
                speaker_attribution=attribution,
                candidate_speakers=candidates,
            )
        )
    return aligned


def build_signal_metrics_metadata(response: AudioOrchestrationResponse) -> Dict[str, Any]:
    """Builds the proposed `signal_metrics['audio_worker_analysis']` JSON structure (no DB write)."""
    return {
        "schema_version": response.schema_version,
        "analysis_id": response.analysis_id,
        "status": response.status,
        "requested_workers": list(response.requested_workers),
        "unrequested_workers": list(response.unrequested_workers),
        "integrity_verified": response.integrity_verified,
        "integrity_failure_code": response.integrity_failure_code,
        "total_execution_ms": response.total_execution_ms,
        "workers": {k: v.model_dump() for k, v in response.workers.items()},
        "aligned_transcript_chunks": [c.model_dump() for c in response.aligned_transcript_chunks],
        "warnings": list(response.warnings),
        "failure_codes": dict(response.failure_codes),
    }


def _compute_aggregate_status(
    summaries: Dict[str, WorkerOutcomeSummary],
    integrity_verified: bool,
    cancelled: bool,
    expected_count: int = 3,
) -> AggregateStatus:
    if cancelled:
        return "CANCELLED"
    if not integrity_verified:
        return "FAILED"
    completed_count = sum(1 for s in summaries.values() if s.status == "COMPLETED")
    if expected_count > 0 and completed_count == expected_count:
        return "COMPLETED"
    if completed_count >= 1:
        return "PARTIAL"
    return "FAILED"


def _make_summary_from_response(
    model_id: str,
    job_id: str,
    resp: AudioWorkerResponse,
) -> WorkerOutcomeSummary:
    return WorkerOutcomeSummary(
        worker_type=resp.worker_type,
        job_id=job_id,
        status=resp.status,
        model_id=model_id,
        model_revision=resp.model_revision,
        model_provenance=resp.model_provenance,
        checkpoint_integrity_status=resp.checkpoint_integrity_status,
        execution_ms=resp.execution_ms,
        results=resp.results if resp.status == "COMPLETED" else None,
        warnings=list(resp.warnings),
        failure_code=resp.failure_code,
        failure_message=resp.failure_message,
        resource_telemetry=resp.resource_telemetry,
    )


def _acquire_job_lock_cancellable(timeout_sec: float, cancel_event: threading.Event) -> bool:
    """Polls non-blocking acquire so cancellation can never leak a background lock."""
    deadline = time.monotonic() + max(0.0, timeout_sec)
    while True:
        if cancel_event.is_set():
            return False
        if _PROCESS_LOCAL_JOB_LOCK.acquire(blocking=False):
            if cancel_event.is_set():
                _PROCESS_LOCAL_JOB_LOCK.release()
                return False
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return False
        time.sleep(min(0.02, remaining))


# ---------------------------------------------------------------------------
# Public orchestrator
# ---------------------------------------------------------------------------

WorkerInvoker = Callable[..., Awaitable[AudioWorkerResponse]]


async def orchestrate_audio_workers(
    request: AudioOrchestrationRequest | Dict[str, Any],
    *,
    worker_invoker: WorkerInvoker = run_audio_worker_async,
    cancel_event: Optional[threading.Event] = None,
    require_integration_enabled: bool = True,
    max_audio_file_bytes: int = DEFAULT_MAX_AUDIO_FILE_BYTES,
) -> AudioOrchestrationResponse:
    """
    Sequentially orchestrates Whisper -> Community-1 -> AST on one verified working copy.

    Concurrency scope: process-local job lock (`_PROCESS_LOCAL_JOB_LOCK`).
    Does NOT protect across multiple FastAPI processes or containers.
    """
    t0 = time.monotonic()
    req = (
        request
        if isinstance(request, AudioOrchestrationRequest)
        else AudioOrchestrationRequest.model_validate(request)
    )

    warnings: List[str] = []
    failure_codes: Dict[str, str] = {}
    summaries: Dict[str, WorkerOutcomeSummary] = {}

    if cancel_event is not None and cancel_event.is_set():
        return AudioOrchestrationResponse(
            analysis_id=req.analysis_id,
            case_id=req.case_id,
            evidence_id=req.evidence_id,
            input_audio_sha256=req.expected_audio_sha256,
            status="CANCELLED",
            integrity_verified=False,
            total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
            workers={},
            warnings=["Orchestration cancelled before execution."],
            failure_codes={"orchestration": "JOB_CANCELLED"},
        )

    if require_integration_enabled and not settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED:
        return AudioOrchestrationResponse(
            analysis_id=req.analysis_id,
            case_id=req.case_id,
            evidence_id=req.evidence_id,
            input_audio_sha256=req.expected_audio_sha256,
            status="FAILED",
            integrity_verified=False,
            total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
            workers={},
            warnings=["AUDIO_SUBPROCESS_INTEGRATION_ENABLED is False; no workers invoked and no silent fallback performed."],
            failure_codes={"orchestration": "INTEGRATION_DISABLED"},
        )

    # Acquire job-level lock off the async event loop with cancellation safety
    acquire_cancel = threading.Event()
    if cancel_event is not None and cancel_event.is_set():
        acquire_cancel.set()
    acq_task = asyncio.create_task(
        asyncio.to_thread(_acquire_job_lock_cancellable, req.queue_wait_sec, acquire_cancel)
    )
    try:
        acquired = await acq_task
    except asyncio.CancelledError:
        acquire_cancel.set()
        try:
            got_lock = await asyncio.shield(acq_task)
            if got_lock:
                _PROCESS_LOCAL_JOB_LOCK.release()
        except Exception:
            pass
        raise
    if not acquired:
        if cancel_event is not None and cancel_event.is_set():
            return AudioOrchestrationResponse(
                analysis_id=req.analysis_id,
                case_id=req.case_id,
                evidence_id=req.evidence_id,
                input_audio_sha256=req.expected_audio_sha256,
                status="CANCELLED",
                integrity_verified=False,
                total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
                workers={},
                warnings=["Orchestration cancelled while waiting for job lock."],
                failure_codes={"orchestration": "JOB_CANCELLED"},
            )
        return AudioOrchestrationResponse(
            analysis_id=req.analysis_id,
            case_id=req.case_id,
            evidence_id=req.evidence_id,
            input_audio_sha256=req.expected_audio_sha256,
            status="FAILED",
            integrity_verified=False,
            total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
            workers={},
            warnings=[f"Another audio analysis job is active; queue wait ({req.queue_wait_sec:.1f}s) exceeded."],
            failure_codes={"orchestration": "ORCHESTRATOR_BUSY"},
        )

    try:
        wc_root = Path(req.working_copy_root)
        # 1. Pre-orchestration working-copy & SHA-256 verification
        resolved_audio, fail_code, fail_msg = await asyncio.to_thread(
            validate_working_copy,
            req.working_copy_path,
            wc_root,
            req.expected_audio_sha256,
            max_audio_file_bytes,
        )
        if fail_code is not None or resolved_audio is None:
            return AudioOrchestrationResponse(
                analysis_id=req.analysis_id,
                case_id=req.case_id,
                evidence_id=req.evidence_id,
                input_audio_sha256=req.expected_audio_sha256,
                status="FAILED",
                integrity_verified=False,
                integrity_failure_code=fail_code or "AUDIO_INTEGRITY_FAILED",
                integrity_failure_message="Pre-orchestration evidence integrity verification failed.",
                total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
                workers={},
                warnings=["Working copy failed integrity verification; no workers were invoked."],
                failure_codes={"integrity": fail_code or "AUDIO_INTEGRITY_FAILED"},
            )

        deadline = t0 + req.orchestration_timeout_sec
        integrity_verified = True
        integrity_failure_code: Optional[str] = None
        integrity_failure_message: Optional[str] = None
        cancelled = False

        full_plan: List[Tuple[WorkerType, str, float, Dict[str, Any]]] = [
            ("whisper", settings.AUDIO_ASR_BASE_MODEL, req.whisper_timeout_sec, {"language_hint": req.language_hint}),
            ("community1", COMMUNITY_1_MODEL_ID, req.community1_timeout_sec, {"clustering": "VBxClustering", "embedding_exclude_overlap": True, "min_duration_off": 0.0}),
            ("ast", settings.AUDIO_EVENT_BASE_MODEL, req.ast_timeout_sec, {"threshold": req.ast_threshold}),
        ]
        requested_set = set(req.requested_workers)
        plan = [item for item in full_plan if item[0] in requested_set]
        unrequested: List[WorkerType] = [item[0] for item in full_plan if item[0] not in requested_set]

        for w_type, model_id, w_timeout, opts in plan:
            job_id = f"{req.analysis_id}:{w_type}:{uuid.uuid4().hex[:8]}"

            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                failure_codes[w_type] = "JOB_CANCELLED"
                summaries[w_type] = WorkerOutcomeSummary(
                    worker_type=w_type,
                    job_id=job_id,
                    status="CANCELLED",
                    model_id=model_id,
                    execution_ms=0.0,
                    failure_code="JOB_CANCELLED",
                    failure_message="Orchestration cancelled prior to launching worker.",
                )
                continue

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                failure_codes[w_type] = "ORCHESTRATION_TIMEOUT"
                summaries[w_type] = WorkerOutcomeSummary(
                    worker_type=w_type,
                    job_id=job_id,
                    status="TIMEOUT",
                    model_id=model_id,
                    execution_ms=0.0,
                    failure_code="ORCHESTRATION_TIMEOUT",
                    failure_message="Overall orchestration timeout exhausted before worker launch.",
                )
                continue

            # Community-1 precautionary duration cap (do NOT truncate audio)
            if w_type == "community1" and req.duration_sec > COMMUNITY_1_MAX_DURATION_SEC:
                failure_codes[w_type] = "DURATION_EXCEEDS_WORKER_LIMIT"
                warnings.append(
                    f"Community-1 skipped: duration {req.duration_sec:.2f}s exceeds precautionary "
                    f"{COMMUNITY_1_MAX_DURATION_SEC:.0f}s cap (no audio truncation performed)."
                )
                summaries[w_type] = WorkerOutcomeSummary(
                    worker_type="community1",
                    job_id=job_id,
                    status="RESOURCE_LIMIT",
                    model_id=model_id,
                    model_provenance="pretrained",
                    execution_ms=0.0,
                    failure_code="DURATION_EXCEEDS_WORKER_LIMIT",
                    failure_message=(
                        f"Recording duration {req.duration_sec:.2f}s exceeds configured "
                        f"Community-1 limit ({COMMUNITY_1_MAX_DURATION_SEC:.0f}s)."
                    ),
                )
                continue

            effective_timeout = min(w_timeout, remaining)
            manifest_sha = await asyncio.to_thread(_resolve_server_manifest_sha256, w_type)
            worker_req = AudioWorkerRequest(
                schema_version=WORKER_SCHEMA_VERSION,
                job_id=job_id,
                case_id=req.case_id,
                evidence_id=req.evidence_id,
                worker_type=w_type,
                audio_path=str(resolved_audio),
                audio_sha256=req.expected_audio_sha256,
                model_id=model_id,
                expected_checkpoint_manifest_sha256=manifest_sha,
                runtime_config={
                    "device": "cpu",
                    "cpu_threads": 2,
                    "timeout_sec": effective_timeout,
                    "batch_size": 2,
                },
                options=opts,
            )

            resp = await worker_invoker(
                worker_req,
                working_copy_root=wc_root,
                cancel_event=cancel_event,
                require_integration_enabled=require_integration_enabled,
            )

            summary = _make_summary_from_response(model_id, job_id, resp)
            summaries[w_type] = summary
            if summary.failure_code:
                failure_codes[w_type] = summary.failure_code

            if resp.status == "CANCELLED":
                cancelled = True
                break

            # Evidence integrity failure immediately aborts remaining workers and clears results
            if resp.failure_code in EVIDENCE_INTEGRITY_CODES:
                integrity_verified = False
                integrity_failure_code = resp.failure_code
                integrity_failure_message = "Evidence integrity failure detected during worker execution."
                warnings.append("Orchestration halted due to evidence integrity failure.")
                break

        # Final post-orchestration evidence SHA-256 verification
        if integrity_verified and not cancelled:
            post_sha = await asyncio.to_thread(sha256_file, resolved_audio)
            if post_sha != req.expected_audio_sha256:
                integrity_verified = False
                integrity_failure_code = "AUDIO_SHA256_MISMATCH_POST"
                integrity_failure_message = "Evidence working-copy SHA-256 changed after orchestration."
                failure_codes["integrity"] = integrity_failure_code
                warnings.append("Post-orchestration SHA-256 mismatch; all worker findings withheld.")

        # Withhold accumulated results whenever evidence integrity fails
        aligned_chunks: List[AlignedTranscriptChunk] = []
        if not integrity_verified:
            for s in summaries.values():
                s.results = None
        else:
            w_res = summaries.get("whisper")
            c_res = summaries.get("community1")
            if w_res and w_res.status == "COMPLETED" and w_res.results:
                w_segs = w_res.results.get("segments") or []
                c_segs = (
                    c_res.results.get("segments")
                    if (c_res and c_res.status == "COMPLETED" and c_res.results)
                    else None
                )
                aligned_chunks = align_chunks_with_speakers(w_segs, c_segs)

        status = _compute_aggregate_status(
            summaries, integrity_verified, cancelled, expected_count=len(req.requested_workers)
        )
        return AudioOrchestrationResponse(
            analysis_id=req.analysis_id,
            case_id=req.case_id,
            evidence_id=req.evidence_id,
            input_audio_sha256=req.expected_audio_sha256,
            status=status,
            integrity_verified=integrity_verified,
            integrity_failure_code=integrity_failure_code,
            integrity_failure_message=integrity_failure_message,
            total_execution_ms=round((time.monotonic() - t0) * 1000.0, 3),
            requested_workers=list(req.requested_workers),
            unrequested_workers=unrequested,
            workers=summaries,
            aligned_transcript_chunks=aligned_chunks,
            warnings=warnings,
            failure_codes=failure_codes,
        )
    finally:
        _PROCESS_LOCAL_JOB_LOCK.release()
