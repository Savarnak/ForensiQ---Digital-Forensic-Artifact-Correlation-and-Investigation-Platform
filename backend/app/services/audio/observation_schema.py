"""
M8C.7A — Strict typed contracts for normalized Audio Forensic Observations.

Design principles:
- Extends / adapts into ForensiQ's existing `NormalizedForensicEvent` schema via
  `AudioForensicObservation.to_normalized_forensic_event()` instead of creating
  a competing timeline event model.
- Strictly separates machine-generated audio observations from verified factual
  claims (`verification_status` is NEVER `DIRECTLY_OBSERVED` or `VERIFIED_FACT`).
- Strictly separates relative audio offsets (`start_offset_sec` / `end_offset_sec`)
  from absolute wall-clock timestamps (`absolute_start_timestamp` / `absolute_end_timestamp`).
- Preserves full model provenance, input evidence SHA-256, deterministic observation IDs,
  and explicit limitations for Whisper, Community-1, and AST outputs.
- Zero database writes, zero ML imports, zero file or network I/O.
"""
from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.evidence.normalized_event import NormalizedForensicEvent
from app.models.audio_evidence import AUDIO_FORENSIC_DISCLAIMER

AUDIO_OBSERVATION_SCHEMA_VERSION = "audio_observation.v1"

AudioObservationType = Literal[
    "AUDIO_TRANSCRIPT_CHUNK",
    "AUDIO_SPEAKER_SEGMENT",
    "AUDIO_ACOUSTIC_EVENT",
]
ObservationProvenance = Literal["MACHINE_GENERATED"]
ObservationVerificationStatus = Literal[
    "MACHINE_GENERATED_UNVERIFIED",
    "LEGACY_UNVERIFIED",
]
ObservationIntegrityStatus = Literal[
    "VERIFIED",
    "UNVERIFIED",
    "MISMATCH",
    "MISSING",
]
TimestampReliability = Literal[
    "RELATIVE_ONLY",
    "VERIFIED_ABSOLUTE",
    "UNKNOWN_ABSOLUTE",
]
SegmentRepresentation = Literal["REGULAR", "EXCLUSIVE"]

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_FORBIDDEN_RECORDING_TIME_SOURCES = frozenset(
    {
        "",
        "unknown",
        "upload_time",
        "uploaded_at",
        "analysis_created_at",
        "created_at",
        "mtime",
        "file_mtime",
        "modified_at",
        "system_time",
    }
)


def deterministic_audio_observation_id(
    *,
    case_id: str,
    evidence_id: str,
    analysis_id: str,
    observation_type: str,
    source_segment_id: str,
    representation: str = "",
) -> str:
    """Produces a stable, deterministic observation ID from immutable source identifiers."""
    canonical = "|".join(
        [
            str(case_id).strip(),
            str(evidence_id).strip(),
            str(analysis_id).strip(),
            str(observation_type).strip(),
            str(source_segment_id).strip(),
            str(representation).strip(),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20].upper()
    return f"AOBS-{digest}"


def parse_explicit_utc_timestamp(value: str) -> datetime:
    """
    Parses an ISO-8601 timestamp string that MUST include an explicit timezone offset
    (e.g., 'Z', '+00:00', '+05:30'). Rejects naive timestamps to avoid unverified
    timezone assumptions.
    """
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Recording-start timestamp must be non-empty.")
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Recording-start timestamp must include an explicit timezone offset.")
    return dt.astimezone(timezone.utc)


def _check_finite(value: Optional[float], field_name: str) -> Optional[float]:
    if value is not None and not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite (no NaN or Inf).")
    return value


class _StrictObsModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


_TRUSTED_RECORDING_TIME_SOURCES = frozenset(
    {
        "VERIFIED_CONTAINER_BWF_HEADER",
        "VERIFIED_EXIF_TIMESTAMP",
        "VERIFIED_TELECOM_CDR_ANCHOR",
        "VERIFIED_DISPATCH_CAD_LOG",
        "VERIFIED_INVESTIGATOR_ATTESTED",
    }
)


class AudioRecordingTimeAnchor(_StrictObsModel):
    """
    Explicit, verified recording-start wall-clock anchor used ONLY to project
    relative audio offsets into absolute UTC timestamps.

    A metadata entry is NOT trusted solely because `verified=True`; its `source`
    must also belong to `_TRUSTED_RECORDING_TIME_SOURCES`.
    """

    recording_start_utc: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=128)
    verified: bool = False
    verified_by: Optional[str] = Field(default=None, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=512)

    @field_validator("recording_start_utc")
    @classmethod
    def _validate_tz_aware(cls, v: str) -> str:
        dt = parse_explicit_utc_timestamp(v)
        return dt.isoformat().replace("+00:00", "Z")

    @field_validator("source")
    @classmethod
    def _validate_source(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned.lower() in _FORBIDDEN_RECORDING_TIME_SOURCES:
            raise ValueError(
                f"Recording-start source '{cleaned}' is not permitted as a reliable recording-time anchor."
            )
        if cleaned.upper() not in _TRUSTED_RECORDING_TIME_SOURCES:
            raise ValueError(
                f"Recording-start source '{cleaned}' is not in the trusted recording-time source allowlist."
            )
        return cleaned.upper()

    def compute_absolute_iso(self, offset_sec: float) -> str:
        base = parse_explicit_utc_timestamp(self.recording_start_utc)
        projected = base + timedelta(seconds=float(offset_sec))
        return projected.isoformat().replace("+00:00", "Z")


class AudioForensicObservation(_StrictObsModel):
    """
    Standardized, provenance-preserving machine-generated audio forensic observation.
    Designed to adapt cleanly into `NormalizedForensicEvent` for M8C.7B LangGraph wiring.
    """

    schema_version: Literal["audio_observation.v1"] = AUDIO_OBSERVATION_SCHEMA_VERSION
    observation_id: str = Field(min_length=1, max_length=64)
    case_id: str = Field(min_length=1, max_length=128)
    evidence_id: str = Field(min_length=1, max_length=128)
    audio_analysis_id: str = Field(min_length=1, max_length=128)
    source_finding_id: Optional[str] = Field(default=None, max_length=128)

    observation_type: AudioObservationType

    # Model provenance
    source_model: Optional[str] = Field(default=None, max_length=256)
    source_model_revision: Optional[str] = Field(default=None, max_length=128)
    model_provenance: str = Field(default="unknown", max_length=64)

    # Evidence integrity
    input_evidence_sha256: Optional[str] = None
    integrity_status: ObservationIntegrityStatus

    # Relative audio timing (seconds from start of recording)
    start_offset_sec: float = Field(ge=0.0)
    end_offset_sec: float = Field(ge=0.0)
    duration_sec: float = Field(ge=0.0)
    audio_duration_sec: Optional[float] = Field(default=None, ge=0.0)

    # Absolute wall-clock timing (ONLY populated with verified explicit anchor)
    absolute_start_timestamp: Optional[str] = Field(default=None, max_length=64)
    absolute_end_timestamp: Optional[str] = Field(default=None, max_length=64)
    timestamp_source: str = Field(min_length=1, max_length=128)
    timestamp_reliability: TimestampReliability
    timestamp_precision: str = Field(default="UNKNOWN", max_length=64)

    # Modality-specific fields
    # 1. Whisper transcript chunk
    transcript_text: Optional[str] = Field(default=None, max_length=200000)
    detected_language: Optional[str] = Field(default=None, max_length=32)
    language_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    # 2. Community-1 speaker diarization segment
    speaker_label: Optional[str] = Field(default=None, max_length=64)
    segment_representation: Optional[SegmentRepresentation] = None
    is_overlap: bool = False
    counts_as_independent_evidence: bool = True
    candidate_speakers: List[Dict[str, Any]] = Field(default_factory=list)

    # 3. AST acoustic event window
    event_label: Optional[str] = Field(default=None, max_length=128)
    model_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    score_is_calibrated_confidence: Literal[False] = False
    classification_threshold: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    all_class_scores: Dict[str, float] = Field(default_factory=dict)

    # Provenance & status
    source_segment_id: str = Field(min_length=1, max_length=128)
    observation_provenance: ObservationProvenance = "MACHINE_GENERATED"
    verification_status: ObservationVerificationStatus = "MACHINE_GENERATED_UNVERIFIED"
    analysis_status: Literal["COMPLETED", "PARTIAL", "FAILED"]
    limitations: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("input_evidence_sha256")
    @classmethod
    def _validate_sha256(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if not _SHA256_RE.match(v):
            raise ValueError("input_evidence_sha256 must be a 64-character hex SHA-256 string.")
        return v.upper()

    @field_validator(
        "start_offset_sec",
        "end_offset_sec",
        "duration_sec",
        "audio_duration_sec",
        "language_probability",
        "model_score",
        "classification_threshold",
    )
    @classmethod
    def _validate_floats(cls, v: Optional[float], info) -> Optional[float]:
        return _check_finite(v, info.field_name)

    @field_validator("all_class_scores")
    @classmethod
    def _validate_all_scores(cls, v: Dict[str, float]) -> Dict[str, float]:
        for k, s in v.items():
            if not math.isfinite(s) or s < 0.0 or s > 1.0:
                raise ValueError(f"AST class score for {k!r} must be finite in [0.0, 1.0].")
        return v

    @model_validator(mode="after")
    def _validate_semantics(self) -> "AudioForensicObservation":
        if self.end_offset_sec < self.start_offset_sec:
            raise ValueError(
                f"end_offset_sec ({self.end_offset_sec}) must be >= start_offset_sec ({self.start_offset_sec})."
            )
        if self.audio_duration_sec is not None and self.end_offset_sec > self.audio_duration_sec + 0.05:
            raise ValueError(
                f"end_offset_sec ({self.end_offset_sec}) exceeds audio_duration_sec ({self.audio_duration_sec})."
            )
        if self.absolute_start_timestamp is not None:
            parse_explicit_utc_timestamp(self.absolute_start_timestamp)
            if self.timestamp_reliability != "VERIFIED_ABSOLUTE":
                raise ValueError(
                    "absolute_start_timestamp may only be populated when timestamp_reliability == 'VERIFIED_ABSOLUTE'."
                )
        elif self.timestamp_reliability == "VERIFIED_ABSOLUTE":
            raise ValueError(
                "timestamp_reliability == 'VERIFIED_ABSOLUTE' requires absolute_start_timestamp."
            )
        if self.absolute_end_timestamp is not None:
            parse_explicit_utc_timestamp(self.absolute_end_timestamp)
        if self.observation_type == "AUDIO_TRANSCRIPT_CHUNK" and self.transcript_text is None:
            raise ValueError("AUDIO_TRANSCRIPT_CHUNK requires transcript_text.")
        if self.observation_type == "AUDIO_SPEAKER_SEGMENT" and not self.speaker_label:
            raise ValueError("AUDIO_SPEAKER_SEGMENT requires speaker_label.")
        if self.observation_type == "AUDIO_ACOUSTIC_EVENT" and not self.event_label:
            raise ValueError("AUDIO_ACOUSTIC_EVENT requires event_label.")
        return self

    def to_normalized_forensic_event(self, *, source_filename: str) -> NormalizedForensicEvent:
        """
        Adapts this typed observation into ForensiQ's existing `NormalizedForensicEvent`
        schema without upgrading machine-generated outputs into verified facts.
        """
        if self.observation_type == "AUDIO_TRANSCRIPT_CHUNK":
            category = "AUDIO_TRANSCRIPT"
            actor = self.speaker_label
            action = "TRANSCRIBED_SPEECH_CHUNK"
            target = None
            raw_event = self.transcript_text or ""
            description = (
                f"Machine-generated transcript chunk [{self.start_offset_sec:.3f}s-"
                f"{self.end_offset_sec:.3f}s] (lang={self.detected_language or 'unknown'}, unverified)."
            )
            confidence = float(self.language_probability) if self.language_probability is not None else 0.0
        elif self.observation_type == "AUDIO_SPEAKER_SEGMENT":
            category = "AUDIO_DIARIZATION"
            actor = self.speaker_label
            action = f"SPEAKER_TURN_{self.segment_representation or 'REGULAR'}"
            target = None
            raw_event = f"{self.speaker_label} [{self.start_offset_sec:.3f}s-{self.end_offset_sec:.3f}s]"
            description = (
                f"Anonymous speaker segment '{self.speaker_label}' "
                f"[{self.start_offset_sec:.3f}s-{self.end_offset_sec:.3f}s] "
                f"(repr={self.segment_representation or 'REGULAR'}, overlap={self.is_overlap}, unverified)."
            )
            confidence = 0.0
        else:
            category = "AUDIO_ACOUSTIC_EVENT"
            actor = None
            action = "DETECTED_ACOUSTIC_PATTERN"
            target = self.event_label
            raw_event = f"{self.event_label}={self.model_score} [{self.start_offset_sec:.3f}s-{self.end_offset_sec:.3f}s]"
            description = (
                f"Unconfirmed acoustic pattern '{self.event_label}' "
                f"[{self.start_offset_sec:.3f}s-{self.end_offset_sec:.3f}s] "
                f"(uncalibrated score={self.model_score}, threshold={self.classification_threshold})."
            )
            confidence = float(self.model_score) if self.model_score is not None else 0.0

        return NormalizedForensicEvent(
            event_id=self.observation_id,
            case_id=self.case_id,
            event_type=self.observation_type,
            category=category,
            event_timestamp=self.absolute_start_timestamp,
            timestamp_raw=f"offset:{self.start_offset_sec:.6f}-{self.end_offset_sec:.6f}s",
            timestamp_timezone="UTC",
            timestamp_precision=self.timestamp_precision,
            timestamp_source=self.timestamp_source,
            is_timestamp_ambiguous=self.absolute_start_timestamp is None,
            source_evidence_id=self.evidence_id,
            source_filename=source_filename,
            source_line_reference=self.source_segment_id,
            provenance={
                "audio_analysis_id": self.audio_analysis_id,
                "source_finding_id": self.source_finding_id,
                "input_evidence_sha256": self.input_evidence_sha256,
                "integrity_status": self.integrity_status,
                "source_model": self.source_model,
                "source_model_revision": self.source_model_revision,
                "model_provenance": self.model_provenance,
                "observation_provenance": self.observation_provenance,
            },
            actor=actor,
            action=action,
            target=target,
            raw_event=raw_event,
            normalized_description=description,
            confidence=confidence,
            verification_status=self.verification_status,
            related_entities=[self.speaker_label] if self.speaker_label else [],
            metadata={
                "start_offset_sec": self.start_offset_sec,
                "end_offset_sec": self.end_offset_sec,
                "duration_sec": self.duration_sec,
                "absolute_end_timestamp": self.absolute_end_timestamp,
                "timestamp_reliability": self.timestamp_reliability,
                "counts_as_independent_evidence": self.counts_as_independent_evidence,
                "score_is_calibrated_confidence": False,
                "limitations": list(self.limitations),
                **self.metadata,
            },
        )


class AudioCorrelationReference(_StrictObsModel):
    """
    Read-only normalized reference to an existing persisted `AudioCorrelation` record.
    Never promotes PENDING_REVIEW correlations into confirmed relationships.
    """

    correlation_id: str = Field(min_length=1, max_length=128)
    case_id: str = Field(min_length=1, max_length=128)
    analysis_id: str = Field(min_length=1, max_length=128)
    source_evidence_id: str = Field(min_length=1, max_length=128)
    target_evidence_id: Optional[str] = Field(default=None, max_length=128)
    correlation_method: str = Field(min_length=1, max_length=80)
    verification_status: str = Field(min_length=1, max_length=40)
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(default="", max_length=2000)
    relevant_timestamps: List[Any] = Field(default_factory=list)
    promoted_to_verified_relationship: Literal[False] = False


class AudioObservationBundle(_StrictObsModel):
    """Aggregate read-only projection for a single persisted `AudioAnalysis` record."""

    schema_version: Literal["audio_observation.v1"] = AUDIO_OBSERVATION_SCHEMA_VERSION
    case_id: str
    evidence_id: str
    analysis_id: str
    analysis_status: str
    source_finding_id: Optional[str] = None
    input_evidence_sha256: Optional[str] = None
    integrity_status: ObservationIntegrityStatus
    selection_policy: str = "EXPLICIT_ANALYSIS_ID"
    legacy_provenance: bool = False
    is_complete: bool = False
    observations: List[AudioForensicObservation] = Field(default_factory=list)
    correlation_references: List[AudioCorrelationReference] = Field(default_factory=list)
    missing_modalities: List[str] = Field(default_factory=list)
    excluded_items: List[Dict[str, Any]] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    disclaimer: str = AUDIO_FORENSIC_DISCLAIMER
