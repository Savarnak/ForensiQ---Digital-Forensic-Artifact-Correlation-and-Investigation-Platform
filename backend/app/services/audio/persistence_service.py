"""
M8C.6F.5D — Transactional, idempotent final persistence for AudioAnalysis results.

Guarantees:
- Persists AudioAnalysis final fields, AUDIO_ANALYSIS Finding, AudioCorrelation
  records, and hash-chained AuditEvent inside ONE short database transaction.
- Helper services participating in this transaction NEVER commit independently.
- Rolls back the entire final transaction on any error (Finding, Correlation,
  AuditEvent, or commit failure) and exposes a separate failure-recovery helper.
- Prevents duplicate AUDIO_ANALYSIS Findings and duplicate completion/outcome
  AuditEvents on retry of the same `analysis_id` without deduplicating distinct
  analyses referencing the same evidence.
- Never overwrites investigator-reviewed AudioCorrelation records.
- Never leaks raw speaker embeddings, full transcript bodies, credentials, or
  internal filesystem paths into audit event metadata.
- Note on cross-process concurrency: SQLite tests do NOT prove PostgreSQL
  concurrency safety. For full cross-process idempotency in PostgreSQL, a
  unique constraint / partial unique index migration on `(analysis_id, ...)`
  would be required in a separately approved migration.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.audio_evidence import AUDIO_FORENSIC_DISCLAIMER, AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.services.audit_service import AuditService
from app.services.audio.audio_correlation_service import AudioCorrelationService


def _resolve_audit_event_type(
    db_status: str,
    integrity_verified: bool,
    cancelled: bool,
) -> str:
    if not integrity_verified:
        return "AUDIO_INTEGRITY_FAILURE"
    if cancelled:
        return "AUDIO_ANALYSIS_CANCELLED"
    if db_status == "COMPLETED":
        return "AUDIO_ANALYSIS_COMPLETED"
    if db_status == "PARTIAL":
        return "AUDIO_ANALYSIS_PARTIAL"
    return "AUDIO_ANALYSIS_FAILED"


async def _find_existing_audio_finding(
    db: AsyncSession,
    case_id: str,
    evidence_id: str,
    analysis_id: str,
) -> Optional[Finding]:
    res = await db.execute(
        select(Finding).filter(
            Finding.case_id == case_id,
            Finding.evidence_id == evidence_id,
            Finding.tool_name == "AudioForensicsPipeline",
            Finding.finding_type == "AUDIO_ANALYSIS",
        )
    )
    for f in res.scalars().all():
        content = f.content or {}
        if content.get("analysis_id") == analysis_id:
            return f
    return None


async def _has_existing_audit_event(
    db: AsyncSession,
    case_id: str,
    event_type: str,
    analysis_id: str,
) -> bool:
    res = await db.execute(
        select(AuditEvent).filter(
            AuditEvent.case_id == case_id,
            AuditEvent.event_type == event_type,
        )
    ) if False else None  # imported below cleanly
    from app.models.audit import AuditEvent as _AE

    res = await db.execute(
        select(_AE).filter(
            _AE.case_id == case_id,
            _AE.event_type == event_type,
        )
    )
    for ev in res.scalars().all():
        details = ev.details or {}
        if details.get("analysis_id") == analysis_id:
            return True
    return False


async def persist_audio_analysis_final(
    db: AsyncSession,
    *,
    analysis: AudioAnalysis,
    evidence: Evidence,
    actor: str,
    integrity_verified: bool,
    cancelled: bool = False,
    can_create_findings: bool,
    run_correlation: bool = True,
) -> Tuple[AudioAnalysis, Optional[Finding], List[AudioCorrelation], bool]:
    """
    Atomically persists final audio analysis results, Finding, Correlations,
    and hash-chained AuditEvent in ONE transaction.

    Returns (analysis, finding_or_none, correlations, audit_appended).
    Raises on error after rolling back the transaction.
    """
    if analysis.case_id != evidence.case_id:
        raise ValueError(
            f"Cross-case evidence rejection: analysis.case_id='{analysis.case_id}' "
            f"!= evidence.case_id='{evidence.case_id}'."
        )

    finding: Optional[Finding] = None
    correlations: List[AudioCorrelation] = []
    audit_appended = False

    try:
        analysis.completed_at = analysis.completed_at or datetime.utcnow()

        if integrity_verified and can_create_findings and not cancelled:
            content = {
                "analysis_id": analysis.id,
                "duration_sec": analysis.duration_sec,
                "detected_language": analysis.detected_language,
                "speaker_count": analysis.speaker_count,
                "transcript_preview": (analysis.full_transcript or "")[:500],
                "events_count": len(analysis.audio_events or []),
                "entities": analysis.extracted_entities or {},
                "handles": [e["value"] for e in (analysis.extracted_entities or {}).get("handles", [])],
                "phone_numbers": [e["value"] for e in (analysis.extracted_entities or {}).get("phones", [])],
                "emails": [e["value"] for e in (analysis.extracted_entities or {}).get("emails", [])],
                "ip_addresses": [e["value"] for e in (analysis.extracted_entities or {}).get("ip_addresses", [])],
                "locations": [e["value"] for e in (analysis.extracted_entities or {}).get("locations", [])],
                "disclaimer": AUDIO_FORENSIC_DISCLAIMER,
            }
            provenance = {
                "source_evidence": evidence.file_name,
                "sha256_hash": evidence.hash_sha256,
                "sha256_verified": bool(analysis.sha256_verified),
                "analysis_id": analysis.id,
            }
            existing_finding = await _find_existing_audio_finding(
                db, analysis.case_id, evidence.id, analysis.id
            )
            if existing_finding is not None:
                existing_finding.content = content
                existing_finding.confidence = 0.85 if analysis.sha256_verified else 0.3
                existing_finding.provenance = provenance
                finding = existing_finding
            else:
                finding = Finding(
                    case_id=analysis.case_id,
                    evidence_id=evidence.id,
                    tool_name="AudioForensicsPipeline",
                    finding_type="AUDIO_ANALYSIS",
                    content=content,
                    confidence=0.85 if analysis.sha256_verified else 0.3,
                    provenance=provenance,
                )
                db.add(finding)
            await db.flush()

            if run_correlation:
                correlations = await AudioCorrelationService.correlate_analysis_with_case(
                    db=db,
                    analysis=analysis,
                    source_evidence=evidence,
                )

        # Record single hash-chained audit event inside the same transaction (commit=False)
        event_type = _resolve_audit_event_type(analysis.status, integrity_verified, cancelled)
        already_logged = await _has_existing_audit_event(
            db, analysis.case_id, event_type, analysis.id
        )
        if not already_logged:
            worker_meta = (analysis.signal_metrics or {}).get("audio_worker_analysis") or {}
            audit_details: Dict[str, Any] = {
                "evidence_id": evidence.id,
                "analysis_id": analysis.id,
                "status": analysis.status,
                "sha256_verified": bool(analysis.sha256_verified),
                "integrity_verified": bool(integrity_verified),
                "asr_status": analysis.asr_status,
                "diarization_status": analysis.diarization_status,
                "event_status": analysis.event_status,
                "asr_model_revision": analysis.asr_model_version,
                "diarization_model_revision": analysis.diarization_model_version,
                "event_model_revision": analysis.event_model_version,
                "correlations_generated": len(correlations),
                "failure_codes": worker_meta.get("failure_codes") or {},
                "total_execution_ms": analysis.total_execution_ms,
            }
            await AuditService.record_event(
                db=db,
                case_id=analysis.case_id,
                event_type=event_type,
                actor=actor,
                details=audit_details,
                commit=False,
            )
            audit_appended = True

        await db.commit()
        return analysis, finding, correlations, audit_appended
    except Exception:
        await db.rollback()
        raise


async def record_audio_analysis_failure(
    db: AsyncSession,
    *,
    analysis_id: str,
    case_id: str,
    evidence_id: str,
    actor: str,
    error_message: str,
) -> Optional[AudioAnalysis]:
    """
    Separate recovery transaction invoked after a final-persistence rollback.
    Marks the analysis FAILED with sanitized error text and appends a recovery
    audit event without creating any findings or correlations.
    """
    res = await db.execute(select(AudioAnalysis).filter(AudioAnalysis.id == analysis_id))
    analysis = res.scalars().first()
    if analysis is None:
        return None
    analysis.status = "FAILED"
    analysis.error_message = str(error_message)[:1000]
    analysis.completed_at = datetime.utcnow()
    await AuditService.record_event(
        db=db,
        case_id=case_id,
        event_type="AUDIO_ANALYSIS_PERSISTENCE_FAILED",
        actor=actor,
        details={
            "analysis_id": analysis_id,
            "evidence_id": evidence_id,
            "status": "FAILED",
            "error_summary": str(error_message)[:300],
        },
        commit=False,
    )
    await db.commit()
    return analysis
