"""
SQLAlchemy ORM models for ForensiQ Audio Forensics analyses and cross-evidence correlations.
Preserves forensic provenance, model versioning, execution metadata, and investigator-in-the-loop review.
"""
from datetime import datetime
import uuid

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

from app.core.database import Base

AUDIO_FORENSIC_DISCLAIMER = (
    "AI-assisted audio forensic analysis for investigator review only. "
    "Speaker labels represent anonymous acoustic sources (not confirmed identities), "
    "and acoustic event labels represent detected sound patterns (not confirmed real-world causes). "
    "Correlations require independent human verification."
)


class AudioAnalysis(Base):
    __tablename__ = "audio_analyses"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    evidence_id = Column(String(36), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = Column(String(36), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)

    # Processing lifecycle: PENDING | PROCESSING | COMPLETED | PARTIAL | FAILED
    status = Column(String(30), default="PENDING", nullable=False, index=True)
    requested_tasks = Column(JSON, default=list, nullable=False)  # ["transcribe", "diarize", "classify"]

    # Audio container & integrity metadata
    duration_sec = Column(Float, nullable=True)
    sample_rate = Column(Integer, nullable=True)
    channels = Column(Integer, nullable=True)
    audio_format = Column(String(30), nullable=True)
    sha256_hash = Column(String(64), nullable=True)
    sha256_verified = Column(Boolean, default=False, nullable=False)
    signal_metrics = Column(JSON, default=dict, nullable=False)

    # A. Multilingual ASR outputs
    detected_language = Column(String(32), nullable=True)
    language_probability = Column(Float, nullable=True)
    full_transcript = Column(Text, nullable=True)
    transcript_segments = Column(JSON, default=list, nullable=False)
    asr_model_name = Column(String(200), nullable=True)
    asr_model_version = Column(String(100), nullable=True)
    asr_status = Column(String(40), default="NOT_RUN", nullable=False)
    asr_execution_ms = Column(Float, nullable=True)

    # B. Speaker Diarization outputs (anonymous labels ONLY)
    speaker_count = Column(Integer, nullable=True)
    speaker_segments = Column(JSON, default=list, nullable=False)
    speaker_embeddings = Column(JSON, default=dict, nullable=False)
    diarization_model_name = Column(String(200), nullable=True)
    diarization_model_version = Column(String(100), nullable=True)
    diarization_status = Column(String(40), default="NOT_RUN", nullable=False)
    diarization_execution_ms = Column(Float, nullable=True)

    # C. Audio Event Classification outputs
    audio_events = Column(JSON, default=list, nullable=False)
    event_model_name = Column(String(200), nullable=True)
    event_model_version = Column(String(100), nullable=True)
    event_status = Column(String(40), default="NOT_RUN", nullable=False)
    event_execution_ms = Column(Float, nullable=True)

    # Structured extracted entities for evidence correlation
    extracted_entities = Column(JSON, default=dict, nullable=False)
    warnings = Column(JSON, default=list, nullable=False)
    error_message = Column(Text, nullable=True)
    disclaimer = Column(Text, default=AUDIO_FORENSIC_DISCLAIMER, nullable=False)
    total_execution_ms = Column(Float, nullable=True)

    # Audit timestamps & actor
    created_by = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime, nullable=True)

    # Relationships
    evidence = relationship("Evidence")
    case = relationship("Case")
    correlations = relationship(
        "AudioCorrelation",
        back_populates="analysis",
        cascade="all, delete-orphan",
    )


class AudioCorrelation(Base):
    __tablename__ = "audio_correlations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    case_id = Column(String(36), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    analysis_id = Column(String(36), ForeignKey("audio_analyses.id", ondelete="CASCADE"), nullable=False, index=True)
    source_evidence_id = Column(String(36), ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True)
    target_evidence_id = Column(String(36), ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True, index=True)

    correlation_method = Column(String(80), nullable=False)
    # e.g. ENTITY_OVERLAP | TEMPORAL_PROXIMITY | KEYWORD_REFERENCE | SPEAKER_EMBEDDING_SIMILARITY
    summary = Column(Text, nullable=False)
    supporting_data = Column(JSON, default=dict, nullable=False)
    relevant_timestamps = Column(JSON, default=list, nullable=False)
    confidence = Column(Float, default=0.0, nullable=False)

    # Investigator-in-the-loop verification status
    verification_status = Column(String(40), default="PENDING_REVIEW", nullable=False, index=True)
    # PENDING_REVIEW | CONFIRMED | DISMISSED | NEEDS_VERIFICATION
    reviewed_by = Column(String(100), nullable=True)
    reviewer_notes = Column(Text, nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    analysis = relationship("AudioAnalysis", back_populates="correlations")
