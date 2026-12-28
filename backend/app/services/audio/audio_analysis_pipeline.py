"""
Unified Audio Forensics Analysis Pipeline.

Orchestrates:
  1. SHA-256 verification & isolated working copy creation (preserves original master evidence)
  2. Container inspection & genuine signal metrics
  3. Multilingual ASR (timestamped transcript + language detection)
  4. Anonymous speaker diarization + transcript/speaker alignment
  5. Multi-label acoustic event pattern detection
  6. Entity extraction from transcript segments
  7. Evidence correlation generation (investigator-in-the-loop)
  8. Persistence of `AudioAnalysis`, `Finding`, `AudioCorrelation`, and hash-chained `AuditEvent`
"""
from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.database import AsyncSessionLocal
from app.core.logging import logger
from app.models.audio_evidence import AUDIO_FORENSIC_DISCLAIMER, AudioAnalysis
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.services.audit_service import AuditService
from app.services.audio.asr_service import ASRService
from app.services.audio.audio_correlation_service import AudioCorrelationService
from app.services.audio.audio_entity_extractor import extract_entities_from_transcript
from app.services.audio.audio_preprocessing import enforce_duration_limit, inspect_audio_file
from app.services.audio.diarization_service import DiarizationService
from app.services.audio.event_detection_service import EventDetectionService
from app.services.evidence_service import EvidenceService


class AudioAnalysisPipeline:
    @classmethod
    async def create_analysis_record(
        cls,
        db: AsyncSession,
        evidence: Evidence,
        requested_tasks: List[str],
        actor: str,
    ) -> AudioAnalysis:
        record = AudioAnalysis(
            evidence_id=evidence.id,
            case_id=evidence.case_id,
            status="PENDING",
            requested_tasks=requested_tasks,
            sha256_hash=evidence.hash_sha256,
            disclaimer=AUDIO_FORENSIC_DISCLAIMER,
            created_by=actor,
        )
        db.add(record)
        await db.commit()
        await db.refresh(record)
        return record

    @classmethod
    async def execute_analysis(
        cls,
        db: AsyncSession,
        analysis_id: str,
        run_asr: bool = True,
        run_diarization: bool = True,
        run_event_classification: bool = True,
        run_correlation: bool = True,
        language_hint: Optional[str] = None,
        event_threshold: Optional[float] = None,
        actor: str = "INVESTIGATOR",
    ) -> AudioAnalysis:
        t_start = time.perf_counter()

        res = await db.execute(select(AudioAnalysis).filter(AudioAnalysis.id == analysis_id))
        analysis = res.scalars().first()
        if not analysis:
            raise ValueError(f"AudioAnalysis record '{analysis_id}' not found.")

        ev_res = await db.execute(select(Evidence).filter(Evidence.id == analysis.evidence_id))
        evidence = ev_res.scalars().first()
        if not evidence:
            analysis.status = "FAILED"
            analysis.error_message = "Source evidence artifact no longer exists."
            await db.commit()
            return analysis

        analysis.status = "PROCESSING"
        await db.commit()

        working_copy_path: Optional[str] = None
        warnings: List[str] = []

        try:
            # 1. Verify SHA-256 & create isolated working copy
            working_copy_path, is_intact = await asyncio.to_thread(
                EvidenceService.create_working_copy, evidence
            )
            analysis.sha256_verified = is_intact
            if not is_intact:
                warnings.append(
                    "INTEGRITY ALERT: Master evidence SHA-256 hash mismatch detected prior to analysis!"
                )

            # 2. Container inspection & genuine acoustic signal metrics
            info = await asyncio.to_thread(inspect_audio_file, working_copy_path)
            enforce_duration_limit(info.get("duration_sec"))
            analysis.duration_sec = info.get("duration_sec")
            analysis.sample_rate = info.get("sample_rate")
            analysis.channels = info.get("channels")
            analysis.audio_format = info.get("audio_format")
            analysis.signal_metrics = info.get("signal_metrics") or {}

            # Update Evidence.extracted_metadata with audio container summary (non-destructive)
            ev_meta = dict(evidence.extracted_metadata or {})
            ev_meta["audio_metadata"] = {
                "duration_sec": analysis.duration_sec,
                "sample_rate": analysis.sample_rate,
                "channels": analysis.channels,
                "audio_format": analysis.audio_format,
                "last_analysis_id": analysis.id,
            }
            evidence.extracted_metadata = ev_meta

            component_statuses: List[str] = []

            # 3. Multilingual ASR
            transcript_segments: List[Dict[str, Any]] = []
            if run_asr:
                asr_res = await asyncio.to_thread(
                    ASRService.transcribe, working_copy_path, language_hint
                )
                analysis.asr_status = asr_res["status"]
                analysis.asr_model_name = asr_res.get("model_name")
                analysis.asr_model_version = asr_res.get("model_version")
                analysis.asr_execution_ms = asr_res.get("execution_ms")
                analysis.detected_language = asr_res.get("detected_language")
                analysis.language_probability = asr_res.get("language_probability")
                analysis.full_transcript = asr_res.get("full_transcript") or ""
                transcript_segments = asr_res.get("segments") or []
                warnings.extend(asr_res.get("warnings") or [])
                component_statuses.append(asr_res["status"])

            # 4. Speaker Diarization (anonymous labels ONLY)
            if run_diarization:
                diar_res = await asyncio.to_thread(DiarizationService.diarize, working_copy_path)
                analysis.diarization_status = diar_res["status"]
                analysis.diarization_model_name = diar_res.get("model_name")
                analysis.diarization_model_version = diar_res.get("model_version")
                analysis.diarization_execution_ms = diar_res.get("execution_ms")
                analysis.speaker_count = diar_res.get("speaker_count")
                analysis.speaker_segments = diar_res.get("segments") or []
                analysis.speaker_embeddings = diar_res.get("embeddings") or {}
                warnings.extend(diar_res.get("warnings") or [])
                component_statuses.append(diar_res["status"])

                if transcript_segments and analysis.speaker_segments:
                    transcript_segments = DiarizationService.align_transcript_with_speakers(
                        transcript_segments, analysis.speaker_segments
                    )

            analysis.transcript_segments = transcript_segments

            # 5. Audio Event Classification
            if run_event_classification:
                ev_cls_res = await asyncio.to_thread(
                    EventDetectionService.classify, working_copy_path, event_threshold
                )
                analysis.event_status = ev_cls_res["status"]
                analysis.event_model_name = ev_cls_res.get("model_name")
                analysis.event_model_version = ev_cls_res.get("model_version")
                analysis.event_execution_ms = ev_cls_res.get("execution_ms")
                analysis.audio_events = ev_cls_res.get("events") or []
                warnings.extend(ev_cls_res.get("warnings") or [])
                component_statuses.append(ev_cls_res["status"])

            # 6. Structured Entity Extraction from transcript
            analysis.extracted_entities = extract_entities_from_transcript(
                analysis.transcript_segments or [],
                analysis.full_transcript or "",
            )

            # 7. Persist summarized Finding for ForensiQ's existing orchestration / reports
            finding = Finding(
                case_id=analysis.case_id,
                evidence_id=evidence.id,
                tool_name="AudioForensicsPipeline",
                finding_type="AUDIO_ANALYSIS",
                content={
                    "analysis_id": analysis.id,
                    "duration_sec": analysis.duration_sec,
                    "detected_language": analysis.detected_language,
                    "speaker_count": analysis.speaker_count,
                    "transcript_preview": (analysis.full_transcript or "")[:500],
                    "events_count": len(analysis.audio_events or []),
                    "entities": analysis.extracted_entities,
                    "handles": [e["value"] for e in (analysis.extracted_entities or {}).get("handles", [])],
                    "phone_numbers": [e["value"] for e in (analysis.extracted_entities or {}).get("phones", [])],
                    "emails": [e["value"] for e in (analysis.extracted_entities or {}).get("emails", [])],
                    "ip_addresses": [e["value"] for e in (analysis.extracted_entities or {}).get("ip_addresses", [])],
                    "locations": [e["value"] for e in (analysis.extracted_entities or {}).get("locations", [])],
                    "disclaimer": AUDIO_FORENSIC_DISCLAIMER,
                },
                confidence=0.85 if is_intact else 0.3,
                provenance={
                    "source_evidence": evidence.file_name,
                    "sha256_hash": evidence.hash_sha256,
                    "sha256_verified": is_intact,
                    "analysis_id": analysis.id,
                },
            )
            db.add(finding)
            await db.flush()

            # 8. Evidence Correlation (investigator-in-the-loop)
            correlations_count = 0
            if run_correlation:
                corrs = await AudioCorrelationService.correlate_analysis_with_case(
                    db=db, analysis=analysis, source_evidence=evidence
                )
                correlations_count = len(corrs)

            # Determine honest overall pipeline status
            if component_statuses and all(s == "COMPLETED" for s in component_statuses):
                analysis.status = "COMPLETED"
            elif any(s == "COMPLETED" for s in component_statuses):
                analysis.status = "PARTIAL"
            else:
                analysis.status = "PARTIAL"  # Preprocessing/integrity/metadata succeeded even if ML runtimes absent

            analysis.warnings = warnings
            analysis.total_execution_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            analysis.completed_at = datetime.utcnow()

            await AuditService.record_event(
                db=db,
                case_id=analysis.case_id,
                event_type="AUDIO_ANALYSIS_COMPLETED",
                actor=actor,
                details={
                    "evidence_id": evidence.id,
                    "analysis_id": analysis.id,
                    "status": analysis.status,
                    "sha256_verified": is_intact,
                    "asr_status": analysis.asr_status,
                    "diarization_status": analysis.diarization_status,
                    "event_status": analysis.event_status,
                    "correlations_generated": correlations_count,
                    "total_execution_ms": analysis.total_execution_ms,
                },
            )

            await db.commit()
            await db.refresh(analysis)
            return analysis

        except Exception as exc:
            logger.error(f"[AudioAnalysisPipeline] Error analyzing evidence {evidence.id}: {exc}")
            analysis.status = "FAILED"
            analysis.error_message = str(exc)
            analysis.warnings = warnings
            analysis.total_execution_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            analysis.completed_at = datetime.utcnow()
            await db.commit()
            await db.refresh(analysis)
            return analysis
        finally:
            if working_copy_path:
                EvidenceService.safe_remove_file(working_copy_path)

    @classmethod
    async def execute_analysis_in_background(
        cls,
        analysis_id: str,
        **kwargs: Any,
    ) -> None:
        """Runs analysis inside a fresh async SQLAlchemy session (FastAPI BackgroundTasks safe)."""
        async with AsyncSessionLocal() as session:
            await cls.execute_analysis(session, analysis_id, **kwargs)
