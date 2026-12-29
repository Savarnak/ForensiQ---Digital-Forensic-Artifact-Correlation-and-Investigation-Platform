"""
M8C.6F.5C — Pure result-mapping layer from `audio_orchestration.v1`
to existing `AudioAnalysis` pipeline fields.

Guarantees:
- Pure function: ZERO database writes, ZERO ML imports, ZERO I/O.
- Preserves full versioned worker metadata under
  `signal_metrics["audio_worker_analysis"]` by merging (never overwriting
  unrelated container/acoustic inspection metrics).
- Maps orchestration `CANCELLED` to DB-compatible `FAILED` with explicit
  cancellation metadata (no DB migration required).
- Invalidates all finding-bearing fields when `integrity_verified` is False.
- Never exposes raw speaker embeddings.
"""
from __future__ import annotations

from typing import Any, Dict, List

from app.services.audio.worker_orchestrator import (
    AudioOrchestrationResponse,
    build_signal_metrics_metadata,
)


def map_orchestration_to_pipeline_fields(
    response: AudioOrchestrationResponse,
    existing_signal_metrics: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Maps an `AudioOrchestrationResponse` onto existing `AudioAnalysis` fields."""
    merged_metrics = dict(existing_signal_metrics or {})
    merged_metrics["audio_worker_analysis"] = build_signal_metrics_metadata(response)

    warnings: List[str] = list(response.warnings)
    for w in response.workers.values():
        warnings.extend(w.warnings)

    # DB enum compatibility: AudioAnalysis.status supports PENDING|PROCESSING|COMPLETED|PARTIAL|FAILED
    if response.status == "CANCELLED":
        db_status = "FAILED"
        merged_metrics["audio_worker_analysis"]["cancellation_mapped_to_db_status"] = "FAILED"
    else:
        db_status = response.status

    # Integrity failure invalidates all accumulated worker outputs
    if not response.integrity_verified:
        return {
            "status": "FAILED",
            "integrity_verified": False,
            "error_message": response.integrity_failure_message or response.integrity_failure_code or "Evidence integrity verification failed.",
            "signal_metrics": merged_metrics,
            "warnings": warnings,
            "asr_status": "FAILED",
            "asr_model_name": None,
            "asr_model_version": None,
            "asr_execution_ms": None,
            "detected_language": None,
            "language_probability": None,
            "full_transcript": "",
            "transcript_segments": [],
            "diarization_status": "FAILED",
            "diarization_model_name": None,
            "diarization_model_version": None,
            "diarization_execution_ms": None,
            "speaker_count": None,
            "speaker_segments": [],
            "speaker_embeddings": {},
            "event_status": "FAILED",
            "event_model_name": None,
            "event_model_version": None,
            "event_execution_ms": None,
            "audio_events": [],
            "can_extract_entities": False,
            "can_create_findings": False,
        }

    w_sum = response.workers.get("whisper")
    c_sum = response.workers.get("community1")
    a_sum = response.workers.get("ast")

    w_res = w_sum.results if (w_sum and w_sum.status == "COMPLETED" and w_sum.results) else None
    c_res = c_sum.results if (c_sum and c_sum.status == "COMPLETED" and c_sum.results) else None
    a_res = a_sum.results if (a_sum and a_sum.status == "COMPLETED" and a_sum.results) else None

    aligned_segments = [c.model_dump() for c in response.aligned_transcript_chunks]

    return {
        "status": db_status,
        "integrity_verified": True,
        "error_message": None if db_status in ("COMPLETED", "PARTIAL") else (
            "Orchestration cancelled." if response.status == "CANCELLED" else "All audio workers failed or were unavailable."
        ),
        "signal_metrics": merged_metrics,
        "warnings": warnings,
        # Whisper ASR
        "asr_status": w_sum.status if w_sum else "NOT_RUN",
        "asr_model_name": w_sum.model_id if w_sum else None,
        "asr_model_version": w_sum.model_revision if w_sum else None,
        "asr_execution_ms": w_sum.execution_ms if w_sum else None,
        "detected_language": w_res.get("detected_language") if w_res else None,
        "language_probability": w_res.get("language_probability") if w_res else None,
        "full_transcript": (w_res.get("full_transcript") or "") if w_res else "",
        "transcript_segments": aligned_segments if w_res else [],
        # Community-1 Diarization (never expose raw embeddings)
        "diarization_status": c_sum.status if c_sum else "NOT_RUN",
        "diarization_model_name": c_sum.model_id if c_sum else None,
        "diarization_model_version": c_sum.model_revision if c_sum else None,
        "diarization_execution_ms": c_sum.execution_ms if c_sum else None,
        "speaker_count": c_res.get("speaker_count") if c_res else None,
        "speaker_segments": (c_res.get("segments") or []) if c_res else [],
        "speaker_embeddings": {},
        # AST Acoustic Event Classification
        "event_status": a_sum.status if a_sum else "NOT_RUN",
        "event_model_name": a_sum.model_id if a_sum else None,
        "event_model_version": a_sum.model_revision if a_sum else None,
        "event_execution_ms": a_sum.execution_ms if a_sum else None,
        "audio_events": (a_res.get("events") or []) if a_res else [],
        # Downstream safety flags
        "can_extract_entities": bool(w_res is not None),
        "can_create_findings": bool(db_status in ("COMPLETED", "PARTIAL")),
    }
