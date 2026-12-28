"""
Exportable Audio Forensics Investigation Report Builder.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence


def build_audio_report(
    evidence: Evidence,
    analysis: AudioAnalysis,
    correlations: List[AudioCorrelation],
) -> Dict[str, Any]:
    return {
        "report_type": "FORENSIQ_AUDIO_FORENSICS_REPORT",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence": {
            "evidence_id": evidence.id,
            "case_id": evidence.case_id,
            "file_name": evidence.file_name,
            "mime_type": evidence.mime_type,
            "file_size_bytes": evidence.file_size_bytes,
            "hash_sha256": evidence.hash_sha256,
            "sha256_verified_before_analysis": analysis.sha256_verified,
            "uploaded_at": evidence.uploaded_at.isoformat() if evidence.uploaded_at else None,
        },
        "audio_properties": {
            "format": analysis.audio_format,
            "duration_sec": analysis.duration_sec,
            "sample_rate": analysis.sample_rate,
            "channels": analysis.channels,
            "signal_metrics": analysis.signal_metrics,
        },
        "analysis_provenance": {
            "analysis_id": analysis.id,
            "status": analysis.status,
            "requested_tasks": analysis.requested_tasks,
            "total_execution_ms": analysis.total_execution_ms,
            "created_by": analysis.created_by,
            "created_at": analysis.created_at.isoformat() if analysis.created_at else None,
            "completed_at": analysis.completed_at.isoformat() if analysis.completed_at else None,
            "models": {
                "asr": {
                    "name": analysis.asr_model_name,
                    "version": analysis.asr_model_version,
                    "status": analysis.asr_status,
                    "execution_ms": analysis.asr_execution_ms,
                },
                "diarization": {
                    "name": analysis.diarization_model_name,
                    "version": analysis.diarization_model_version,
                    "status": analysis.diarization_status,
                    "execution_ms": analysis.diarization_execution_ms,
                },
                "event_classification": {
                    "name": analysis.event_model_name,
                    "version": analysis.event_model_version,
                    "status": analysis.event_status,
                    "execution_ms": analysis.event_execution_ms,
                },
            },
        },
        "asr_results": {
            "detected_language": analysis.detected_language,
            "language_probability": analysis.language_probability,
            "full_transcript": analysis.full_transcript,
            "segments": analysis.transcript_segments,
        },
        "diarization_results": {
            "speaker_count": analysis.speaker_count,
            "segments": analysis.speaker_segments,
            "note": "Speaker labels represent anonymous acoustic sources, not real-world identities.",
        },
        "event_detection_results": {
            "events": analysis.audio_events,
            "note": "Labels indicate detected acoustic patterns only, not confirmed real-world events.",
        },
        "extracted_entities": analysis.extracted_entities,
        "correlations": [
            {
                "id": c.id,
                "method": c.correlation_method,
                "source_evidence_id": c.source_evidence_id,
                "target_evidence_id": c.target_evidence_id,
                "summary": c.summary,
                "relevant_timestamps": c.relevant_timestamps,
                "supporting_data": c.supporting_data,
                "confidence": c.confidence,
                "verification_status": c.verification_status,
                "reviewed_by": c.reviewed_by,
                "reviewer_notes": c.reviewer_notes,
            }
            for c in correlations
        ],
        "warnings": analysis.warnings,
        "disclaimer": analysis.disclaimer,
    }
