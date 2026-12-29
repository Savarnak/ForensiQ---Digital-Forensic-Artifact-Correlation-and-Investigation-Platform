"""
Pydantic v2 schemas for ForensiQ Audio Forensics APIs.
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class AudioAnalyzeRequest(BaseModel):
    evidence_id: str
    run_asr: bool = True
    run_diarization: bool = True
    run_event_classification: bool = True
    run_correlation: bool = True
    language_hint: Optional[str] = Field(None, description="Optional ISO 639-1 hint (e.g., 'en', 'hi', 'ta').")
    event_threshold: Optional[float] = Field(None, ge=0.05, le=0.95)
    run_async: bool = Field(False, description="Run pipeline in FastAPI background task queue.")


class AudioComponentRequest(BaseModel):
    evidence_id: str
    language_hint: Optional[str] = None
    event_threshold: Optional[float] = Field(None, ge=0.05, le=0.95)


class TranscriptSegment(BaseModel):
    start_sec: float
    end_sec: float
    text: str
    speaker: Optional[str] = None
    language: Optional[str] = None
    confidence: Optional[float] = None


class SpeakerSegment(BaseModel):
    speaker: str  # Strictly anonymous: "Speaker 1", "Speaker 2", ...
    start_sec: float
    end_sec: float
    overlap: bool = False
    confidence: Optional[float] = None


class AudioEventDetection(BaseModel):
    label: str
    display_label: str
    start_sec: float
    end_sec: float
    confidence: float
    pattern_status: str = "DETECTED_ACOUSTIC_PATTERN_UNCONFIRMED"
    note: str = "Acoustic pattern match only; does not confirm the real-world source event."


class AudioCorrelationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    analysis_id: str
    source_evidence_id: str
    target_evidence_id: Optional[str] = None
    correlation_method: str
    summary: str
    supporting_data: Dict[str, Any] = Field(default_factory=dict)
    relevant_timestamps: List[Any] = Field(default_factory=list)
    confidence: float
    verification_status: str
    reviewed_by: Optional[str] = None
    reviewer_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime


class AudioCorrelationReviewRequest(BaseModel):
    status: str = Field(..., pattern="^(CONFIRMED|DISMISSED|NEEDS_VERIFICATION|PENDING_REVIEW)$")
    reviewer_notes: Optional[str] = None


class AudioAnalysisResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    evidence_id: str
    case_id: str
    status: str
    requested_tasks: List[str] = Field(default_factory=list)

    duration_sec: Optional[float] = None
    sample_rate: Optional[int] = None
    channels: Optional[int] = None
    audio_format: Optional[str] = None
    sha256_hash: Optional[str] = None
    sha256_verified: bool = False
    signal_metrics: Dict[str, Any] = Field(default_factory=dict)

    detected_language: Optional[str] = None
    language_probability: Optional[float] = None
    full_transcript: Optional[str] = None
    transcript_segments: List[Dict[str, Any]] = Field(default_factory=list)
    asr_model_name: Optional[str] = None
    asr_model_version: Optional[str] = None
    asr_status: str
    asr_execution_ms: Optional[float] = None

    speaker_count: Optional[int] = None
    speaker_segments: List[Dict[str, Any]] = Field(default_factory=list)
    diarization_model_name: Optional[str] = None
    diarization_model_version: Optional[str] = None
    diarization_status: str
    diarization_execution_ms: Optional[float] = None

    audio_events: List[Dict[str, Any]] = Field(default_factory=list)
    event_model_name: Optional[str] = None
    event_model_version: Optional[str] = None
    event_status: str
    event_execution_ms: Optional[float] = None

    extracted_entities: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)
    error_message: Optional[str] = None
    disclaimer: str
    total_execution_ms: Optional[float] = None

    created_by: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None


class AudioUploadResponse(BaseModel):
    evidence_id: str
    case_id: str
    file_name: str
    file_type: str
    mime_type: Optional[str] = None
    file_size_bytes: str
    hash_sha256: str
    duration_sec: Optional[float] = None
    sample_rate: Optional[int] = None
    channels: Optional[int] = None
    audio_format: Optional[str] = None
    uploaded_at: datetime
    message: str


class AudioEvidenceResultsResponse(BaseModel):
    evidence_id: str
    case_id: str
    file_name: str
    hash_sha256: Optional[str] = None
    integrity_verified: bool
    latest_analysis: Optional[AudioAnalysisResponse] = None
    analyses_count: int = 0
    correlations: List[AudioCorrelationResponse] = Field(default_factory=list)
    models_status: Dict[str, Any] = Field(default_factory=dict)


class AudioAnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    evidence_id: str
    case_id: str
    status: str
    requested_tasks: List[str] = Field(default_factory=list)
    created_by: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None
    total_execution_ms: Optional[float] = None
    asr_status: str
    diarization_status: str
    event_status: str
    detected_language: Optional[str] = None
    speaker_count: Optional[int] = None
    events_count: int = 0
    sha256_verified: bool = False
    has_error: bool = False
    is_latest: bool = False


class AudioAnalysisHistoryResponse(BaseModel):
    evidence_id: str
    case_id: str
    total: int
    page: int
    limit: int
    total_pages: int
    items: List[AudioAnalysisSummary] = Field(default_factory=list)


class AudioAnalysisDetailResponse(BaseModel):
    evidence_id: str
    case_id: str
    file_name: str
    hash_sha256: Optional[str] = None
    is_latest: bool = False
    analysis: AudioAnalysisResponse
    correlations: List[AudioCorrelationResponse] = Field(default_factory=list)
    correlations_scope: str = "ANALYSIS_SCOPED"


class AudioSpeakerCompareRequest(BaseModel):
    evidence_id_a: str
    evidence_id_b: str
    speaker_label_a: Optional[str] = None
    speaker_label_b: Optional[str] = None
