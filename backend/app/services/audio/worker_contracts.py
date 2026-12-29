"""
M8C.6F.2 — Versioned Pydantic contracts for isolated audio inference workers.

Schema version: audio_worker.v1
- Rejects malformed requests/responses, unexpected fields (extra="forbid"),
  unsupported schema versions, invalid SHA-256 hashes, and NaN/Inf floats.
- Uses explicit task-specific result schemas (WhisperResult, ASTResult,
  Community1Result) instead of arbitrary untrusted dicts.
"""
from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

WORKER_SCHEMA_VERSION = "audio_worker.v1"

WorkerType = Literal["whisper", "ast", "community1"]
WorkerStatus = Literal[
    "COMPLETED",
    "FAILED",
    "UNAVAILABLE",
    "TIMEOUT",
    "CANCELLED",
    "RESOURCE_LIMIT",
]
ModelProvenance = Literal["fine_tuned", "pretrained", "pretrained_fallback", "unknown"]

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _validate_sha256(value: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ValueError("Must be a 64-character hexadecimal SHA-256 string.")
    return value.upper()


def _validate_finite(value: Optional[float]) -> Optional[float]:
    if value is not None and not math.isfinite(value):
        raise ValueError("Numeric value must be finite (no NaN or Inf).")
    return value


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------------------
# Runtime configuration & task-specific options
# ---------------------------------------------------------------------------

class WorkerRuntimeConfig(_StrictModel):
    device: Literal["cpu"] = "cpu"
    cpu_threads: int = Field(default=2, ge=1, le=4)
    timeout_sec: float = Field(default=300.0, gt=0.0, le=3600.0)
    min_available_ram_bytes: int = Field(default=3 * 1024 * 1024 * 1024, ge=0)
    batch_size: int = Field(default=2, ge=1, le=8)

    @field_validator("timeout_sec")
    @classmethod
    def _check_timeout(cls, v: float) -> float:
        return float(_validate_finite(v))


class WhisperTaskOptions(_StrictModel):
    language_hint: Optional[str] = Field(default=None, max_length=16)
    task: Literal["transcribe"] = "transcribe"


class ASTTaskOptions(_StrictModel):
    threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    top_k: int = Field(default=10, ge=1, le=50)

    @field_validator("threshold")
    @classmethod
    def _check_threshold(cls, v: float) -> float:
        return float(_validate_finite(v))


class Community1TaskOptions(_StrictModel):
    clustering: Literal["VBxClustering"] = "VBxClustering"
    embedding_exclude_overlap: bool = True
    min_duration_off: float = Field(default=0.0, ge=0.0, le=10.0)
    # No num_speakers forcing permitted in baseline contract unless explicitly added later.

    @field_validator("min_duration_off")
    @classmethod
    def _check_min_off(cls, v: float) -> float:
        return float(_validate_finite(v))


TaskOptionsUnion = Union[WhisperTaskOptions, ASTTaskOptions, Community1TaskOptions]


# ---------------------------------------------------------------------------
# Request schema
# ---------------------------------------------------------------------------

class AudioWorkerRequest(_StrictModel):
    schema_version: Literal["audio_worker.v1"] = WORKER_SCHEMA_VERSION
    job_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    evidence_id: str = Field(min_length=1, max_length=128)
    worker_type: WorkerType
    audio_path: str = Field(min_length=1, max_length=1024)
    audio_sha256: str
    model_id: str = Field(min_length=1, max_length=256)
    expected_checkpoint_manifest_sha256: Optional[str] = None
    runtime_config: WorkerRuntimeConfig = Field(default_factory=WorkerRuntimeConfig)
    options: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("audio_sha256")
    @classmethod
    def _check_audio_sha(cls, v: str) -> str:
        return _validate_sha256(v)

    @field_validator("expected_checkpoint_manifest_sha256")
    @classmethod
    def _check_manifest_sha(cls, v: Optional[str]) -> Optional[str]:
        return _validate_sha256(v) if v is not None else None

    @model_validator(mode="after")
    def _validate_options_for_worker(self) -> "AudioWorkerRequest":
        if self.worker_type == "whisper":
            validated = WhisperTaskOptions.model_validate(self.options)
        elif self.worker_type == "ast":
            validated = ASTTaskOptions.model_validate(self.options)
        elif self.worker_type == "community1":
            validated = Community1TaskOptions.model_validate(self.options)
        else:
            raise ValueError(f"Unsupported worker_type: {self.worker_type!r}")
        self.options = validated.model_dump()
        return self


# ---------------------------------------------------------------------------
# Task-specific result schemas
# ---------------------------------------------------------------------------

class TranscriptSegmentItem(_StrictModel):
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    text: str = Field(max_length=20000)

    @field_validator("start_sec", "end_sec")
    @classmethod
    def _check_finite(cls, v: float) -> float:
        return float(_validate_finite(v))


class WhisperResult(_StrictModel):
    detected_language: Optional[str] = Field(default=None, max_length=32)
    language_determination_method: Optional[str] = Field(default=None, max_length=64)
    language_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    audio_duration_sec: Optional[float] = Field(default=None, ge=0.0)
    chunk_duration_sec: Optional[float] = Field(default=None, gt=0.0)
    timestamp_precision: Optional[str] = Field(default=None, max_length=64)
    timestamp_generation_method: Optional[str] = Field(default=None, max_length=128)
    full_transcript: str = Field(default="", max_length=200000)
    segments: List[TranscriptSegmentItem] = Field(default_factory=list)

    @field_validator("language_probability", "audio_duration_sec", "chunk_duration_sec")
    @classmethod
    def _check_prob(cls, v: Optional[float]) -> Optional[float]:
        return _validate_finite(v)


class AudioEventItem(_StrictModel):
    label: str = Field(min_length=1, max_length=128)
    score: float = Field(ge=0.0, le=1.0)
    class_id: Optional[int] = Field(default=None, ge=0)

    @field_validator("score")
    @classmethod
    def _check_score(cls, v: float) -> float:
        return float(_validate_finite(v))


class ASTWindowItem(_StrictModel):
    window_index: int = Field(ge=0)
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    scores: Dict[str, float] = Field(default_factory=dict)
    detected_events: List[AudioEventItem] = Field(default_factory=list)
    threshold: float = Field(ge=0.0, le=1.0)

    @field_validator("start_sec", "end_sec", "threshold")
    @classmethod
    def _check_win_finite(cls, v: float) -> float:
        return float(_validate_finite(v))

    @field_validator("scores")
    @classmethod
    def _check_scores(cls, v: Dict[str, float]) -> Dict[str, float]:
        for k, s in v.items():
            if not math.isfinite(s) or s < 0.0 or s > 1.0:
                raise ValueError(f"AST class score for {k!r} must be finite in [0.0, 1.0].")
        return v


class ASTResult(_StrictModel):
    threshold: float = Field(ge=0.0, le=1.0)
    audio_duration_sec: Optional[float] = Field(default=None, ge=0.0)
    window_duration_sec: Optional[float] = Field(default=None, gt=0.0)
    timestamp_precision: Optional[str] = Field(default=None, max_length=64)
    events: List[AudioEventItem] = Field(default_factory=list)
    windows: List[ASTWindowItem] = Field(default_factory=list)

    @field_validator("threshold", "audio_duration_sec", "window_duration_sec")
    @classmethod
    def _check_thr(cls, v: Optional[float]) -> Optional[float]:
        return _validate_finite(v)


class DiarizationSegmentItem(_StrictModel):
    speaker: str = Field(min_length=1, max_length=64)
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    duration_sec: float = Field(ge=0.0)

    @field_validator("start_sec", "end_sec", "duration_sec")
    @classmethod
    def _check_finite(cls, v: float) -> float:
        return float(_validate_finite(v))


class OverlapRegionItem(_StrictModel):
    start_sec: float = Field(ge=0.0)
    end_sec: float = Field(ge=0.0)
    duration_sec: float = Field(ge=0.0)

    @field_validator("start_sec", "end_sec", "duration_sec")
    @classmethod
    def _check_finite(cls, v: float) -> float:
        return float(_validate_finite(v))


class Community1Result(_StrictModel):
    speaker_count: int = Field(ge=0)
    anonymous_speakers: List[str] = Field(default_factory=list)
    segments: List[DiarizationSegmentItem] = Field(default_factory=list)
    exclusive_segments: List[DiarizationSegmentItem] = Field(default_factory=list)
    overlaps: List[OverlapRegionItem] = Field(default_factory=list)
    audio_duration_sec: Optional[float] = Field(default=None, ge=0.0)
    total_speech_duration_sec: Optional[float] = Field(default=None, ge=0.0)
    total_overlap_duration_sec: Optional[float] = Field(default=None, ge=0.0)
    timestamp_precision: Optional[str] = Field(default=None, max_length=64)
    diarization_method: Optional[str] = Field(default=None, max_length=128)
    model_id: Optional[str] = Field(default=None, max_length=256)
    model_revision: Optional[str] = Field(default=None, max_length=128)
    max_supported_duration_sec: Optional[float] = Field(default=None, gt=0.0)

    @field_validator(
        "audio_duration_sec",
        "total_speech_duration_sec",
        "total_overlap_duration_sec",
        "max_supported_duration_sec",
    )
    @classmethod
    def _check_dur_finite(cls, v: Optional[float]) -> Optional[float]:
        return _validate_finite(v)

    @model_validator(mode="after")
    def _check_consistency(self) -> "Community1Result":
        if self.speaker_count != len(self.anonymous_speakers):
            raise ValueError("speaker_count must equal len(anonymous_speakers).")
        for seg in self.segments:
            if seg.start_sec >= seg.end_sec:
                raise ValueError(f"Segment start_sec >= end_sec: {seg}")
        for ov in self.overlaps:
            if ov.start_sec >= ov.end_sec:
                raise ValueError(f"Overlap start_sec >= end_sec: {ov}")
        return self


# ---------------------------------------------------------------------------
# Response schema
# ---------------------------------------------------------------------------

class AudioWorkerResponse(_StrictModel):
    schema_version: Literal["audio_worker.v1"] = WORKER_SCHEMA_VERSION
    job_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    evidence_id: str = Field(min_length=1, max_length=128)
    worker_type: WorkerType
    input_audio_sha256: str
    status: WorkerStatus
    model_provenance: ModelProvenance = "unknown"
    model_revision: Optional[str] = Field(default=None, max_length=128)
    checkpoint_integrity_status: Optional[str] = Field(default=None, max_length=64)
    execution_ms: float = Field(ge=0.0)
    results: Optional[Dict[str, Any]] = None
    warnings: List[str] = Field(default_factory=list, max_length=100)
    failure_code: Optional[str] = Field(default=None, max_length=128)
    failure_message: Optional[str] = Field(default=None, max_length=2000)
    resource_telemetry: Optional[Dict[str, Any]] = None

    @field_validator("input_audio_sha256")
    @classmethod
    def _check_sha(cls, v: str) -> str:
        return _validate_sha256(v)

    @field_validator("execution_ms")
    @classmethod
    def _check_exec_ms(cls, v: float) -> float:
        return float(_validate_finite(v))

    @model_validator(mode="after")
    def _validate_results_for_worker(self) -> "AudioWorkerResponse":
        if self.status == "COMPLETED" and self.results is not None:
            if self.worker_type == "whisper":
                self.results = WhisperResult.model_validate(self.results).model_dump()
            elif self.worker_type == "ast":
                self.results = ASTResult.model_validate(self.results).model_dump()
            elif self.worker_type == "community1":
                self.results = Community1Result.model_validate(self.results).model_dump()
        elif self.status != "COMPLETED" and self.results is not None:
            # Non-completed responses must not persist partial untrusted result dicts.
            self.results = None
        return self
