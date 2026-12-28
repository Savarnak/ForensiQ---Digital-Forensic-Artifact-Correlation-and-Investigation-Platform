"""Add audio_analyses and audio_correlations tables

Revision ID: 0003_add_audio_forensics
Revises: 0002_widen_entity_ids
Create Date: 2026-12-26
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003_add_audio_forensics"
down_revision: Union[str, None] = "0002_widen_entity_ids"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "audio_analyses",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("evidence_id", sa.String(length=36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", sa.String(length=36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="PENDING"),
        sa.Column("requested_tasks", sa.JSON(), nullable=False),
        sa.Column("duration_sec", sa.Float(), nullable=True),
        sa.Column("sample_rate", sa.Integer(), nullable=True),
        sa.Column("channels", sa.Integer(), nullable=True),
        sa.Column("audio_format", sa.String(length=30), nullable=True),
        sa.Column("sha256_hash", sa.String(length=64), nullable=True),
        sa.Column("sha256_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("signal_metrics", sa.JSON(), nullable=False),
        sa.Column("detected_language", sa.String(length=32), nullable=True),
        sa.Column("language_probability", sa.Float(), nullable=True),
        sa.Column("full_transcript", sa.Text(), nullable=True),
        sa.Column("transcript_segments", sa.JSON(), nullable=False),
        sa.Column("asr_model_name", sa.String(length=200), nullable=True),
        sa.Column("asr_model_version", sa.String(length=100), nullable=True),
        sa.Column("asr_status", sa.String(length=40), nullable=False, server_default="NOT_RUN"),
        sa.Column("asr_execution_ms", sa.Float(), nullable=True),
        sa.Column("speaker_count", sa.Integer(), nullable=True),
        sa.Column("speaker_segments", sa.JSON(), nullable=False),
        sa.Column("speaker_embeddings", sa.JSON(), nullable=False),
        sa.Column("diarization_model_name", sa.String(length=200), nullable=True),
        sa.Column("diarization_model_version", sa.String(length=100), nullable=True),
        sa.Column("diarization_status", sa.String(length=40), nullable=False, server_default="NOT_RUN"),
        sa.Column("diarization_execution_ms", sa.Float(), nullable=True),
        sa.Column("audio_events", sa.JSON(), nullable=False),
        sa.Column("event_model_name", sa.String(length=200), nullable=True),
        sa.Column("event_model_version", sa.String(length=100), nullable=True),
        sa.Column("event_status", sa.String(length=40), nullable=False, server_default="NOT_RUN"),
        sa.Column("event_execution_ms", sa.Float(), nullable=True),
        sa.Column("extracted_entities", sa.JSON(), nullable=False),
        sa.Column("warnings", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("disclaimer", sa.Text(), nullable=False),
        sa.Column("total_execution_ms", sa.Float(), nullable=True),
        sa.Column("created_by", sa.String(length=100), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_audio_analyses_evidence_id", "audio_analyses", ["evidence_id"])
    op.create_index("ix_audio_analyses_case_id", "audio_analyses", ["case_id"])
    op.create_index("ix_audio_analyses_status", "audio_analyses", ["status"])

    op.create_table(
        "audio_correlations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("case_id", sa.String(length=36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
        sa.Column("analysis_id", sa.String(length=36), sa.ForeignKey("audio_analyses.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_evidence_id", sa.String(length=36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_evidence_id", sa.String(length=36), sa.ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True),
        sa.Column("correlation_method", sa.String(length=80), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("supporting_data", sa.JSON(), nullable=False),
        sa.Column("relevant_timestamps", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("verification_status", sa.String(length=40), nullable=False, server_default="PENDING_REVIEW"),
        sa.Column("reviewed_by", sa.String(length=100), nullable=True),
        sa.Column("reviewer_notes", sa.Text(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_audio_correlations_case_id", "audio_correlations", ["case_id"])
    op.create_index("ix_audio_correlations_analysis_id", "audio_correlations", ["analysis_id"])
    op.create_index("ix_audio_correlations_source_evidence_id", "audio_correlations", ["source_evidence_id"])
    op.create_index("ix_audio_correlations_verification_status", "audio_correlations", ["verification_status"])


def downgrade() -> None:
    op.drop_table("audio_correlations")
    op.drop_table("audio_analyses")
