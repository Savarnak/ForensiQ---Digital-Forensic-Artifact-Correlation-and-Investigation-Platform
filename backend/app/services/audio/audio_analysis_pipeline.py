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
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.logging import logger
from app.models.audio_evidence import AUDIO_FORENSIC_DISCLAIMER, AudioAnalysis
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.services.audit_service import AuditService
from app.services.audio.audio_correlation_service import AudioCorrelationService
from app.services.audio.audio_entity_extractor import extract_entities_from_transcript
from app.services.audio.audio_preprocessing import enforce_duration_limit, inspect_audio_file
from app.services.audio.persistence_service import (
    persist_audio_analysis_final,
    record_audio_analysis_failure,
)
from app.services.audio.result_mapper import map_orchestration_to_pipeline_fields
from app.services.audio.worker_orchestrator import (
    AudioOrchestrationRequest,
    orchestrate_audio_workers,
)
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
        trusted_wc_root: Optional[str] = None
        warnings: List[str] = []

        try:
            # 1. Create independently trusted server-side working-copy root & verify SHA-256
            trusted_wc_root = tempfile.mkdtemp(prefix=f"forensiq_wc_{analysis.id[:8]}_")
            working_copy_path, is_intact = await asyncio.to_thread(
                EvidenceService.create_working_copy, evidence, trusted_wc_root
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

            # 3–5. Model execution via isolated subprocess orchestrator (feature-flagged)
            can_extract_entities = False
            can_create_findings = False
            integrity_verified_final = bool(is_intact)
            was_cancelled = False
            transcript_segments: List[Dict[str, Any]] = []

            if settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED:
                requested_workers: List[str] = []
                if run_asr:
                    requested_workers.append("whisper")
                if run_diarization:
                    requested_workers.append("community1")
                if run_event_classification:
                    requested_workers.append("ast")
                if not requested_workers:
                    raise ValueError("At least one audio analysis worker must be requested.")

                orch_req = AudioOrchestrationRequest(
                    analysis_id=analysis.id,
                    case_id=analysis.case_id,
                    evidence_id=evidence.id,
                    working_copy_path=working_copy_path,
                    working_copy_root=trusted_wc_root,
                    expected_audio_sha256=(evidence.hash_sha256 or "").upper(),
                    duration_sec=float(analysis.duration_sec or 0.0),
                    language_hint=language_hint,
                    ast_threshold=float(event_threshold) if event_threshold is not None else float(settings.AUDIO_EVENT_THRESHOLD),
                    requested_workers=requested_workers,  # type: ignore[arg-type]
                )
                orch_resp = await orchestrate_audio_workers(orch_req)
                was_cancelled = orch_resp.status == "CANCELLED"
                mapped = map_orchestration_to_pipeline_fields(orch_resp, analysis.signal_metrics)

                analysis.status = mapped["status"]
                analysis.error_message = mapped["error_message"]
                analysis.signal_metrics = mapped["signal_metrics"]
                warnings.extend(mapped["warnings"])
                integrity_verified_final = bool(is_intact and mapped["integrity_verified"])
                analysis.sha256_verified = integrity_verified_final

                # Non-destructive selective field updates: only touch requested workers
                # (unless evidence integrity failed, which invalidates all outputs).
                if not integrity_verified_final or run_asr:
                    analysis.asr_status = mapped["asr_status"]
                    analysis.asr_model_name = mapped["asr_model_name"]
                    analysis.asr_model_version = mapped["asr_model_version"]
                    analysis.asr_execution_ms = mapped["asr_execution_ms"]
                    analysis.detected_language = mapped["detected_language"]
                    analysis.language_probability = mapped["language_probability"]
                    analysis.full_transcript = mapped["full_transcript"]
                    transcript_segments = mapped["transcript_segments"]
                    analysis.transcript_segments = transcript_segments

                if not integrity_verified_final or run_diarization:
                    analysis.diarization_status = mapped["diarization_status"]
                    analysis.diarization_model_name = mapped["diarization_model_name"]
                    analysis.diarization_model_version = mapped["diarization_model_version"]
                    analysis.diarization_execution_ms = mapped["diarization_execution_ms"]
                    analysis.speaker_count = mapped["speaker_count"]
                    analysis.speaker_segments = mapped["speaker_segments"]
                    analysis.speaker_embeddings = mapped["speaker_embeddings"]

                if not integrity_verified_final or run_event_classification:
                    analysis.event_status = mapped["event_status"]
                    analysis.event_model_name = mapped["event_model_name"]
                    analysis.event_model_version = mapped["event_model_version"]
                    analysis.event_execution_ms = mapped["event_execution_ms"]
                    analysis.audio_events = mapped["audio_events"]

                can_extract_entities = bool(integrity_verified_final and mapped["can_extract_entities"])
                can_create_findings = bool(integrity_verified_final and mapped["can_create_findings"])
            else:
                # Subprocess integration disabled — do NOT trigger remote model downloads.
                analysis.status = "PARTIAL"
                disabled_msg = "Isolated audio subprocess integration is disabled (AUDIO_SUBPROCESS_INTEGRATION_ENABLED=false); no silent remote fallback performed."
                warnings.append(disabled_msg)
                if run_asr:
                    analysis.asr_status = "MODEL_UNAVAILABLE"
                if run_diarization:
                    analysis.diarization_status = "MODEL_UNAVAILABLE"
                if run_event_classification:
                    analysis.event_status = "MODEL_UNAVAILABLE"
                analysis.transcript_segments = []
                analysis.speaker_segments = []
                analysis.speaker_embeddings = {}
                analysis.audio_events = []
                can_extract_entities = False
                can_create_findings = False

            # 6. Structured Entity Extraction (only from verified, completed transcript)
            if can_extract_entities:
                analysis.extracted_entities = extract_entities_from_transcript(
                    analysis.transcript_segments or [],
                    analysis.full_transcript or "",
                )
            else:
                analysis.extracted_entities = {}

            analysis.warnings = warnings
            analysis.total_execution_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            analysis.completed_at = datetime.utcnow()

            # 7–8. Atomic single-transaction final persistence (Finding + Correlations + AuditEvent)
            await persist_audio_analysis_final(
                db=db,
                analysis=analysis,
                evidence=evidence,
                actor=actor,
                integrity_verified=integrity_verified_final,
                cancelled=was_cancelled,
                can_create_findings=can_create_findings,
                run_correlation=run_correlation,
            )
            await db.refresh(analysis)
            return analysis

        except Exception as exc:
            logger.error(f"[AudioAnalysisPipeline] Error analyzing evidence {evidence.id}: {exc}")
            await db.rollback()
            recovered = await record_audio_analysis_failure(
                db=db,
                analysis_id=analysis.id,
                case_id=analysis.case_id,
                evidence_id=analysis.evidence_id,
                actor=actor,
                error_message=str(exc),
            )
            return recovered or analysis
        finally:
            if trusted_wc_root:
                shutil.rmtree(trusted_wc_root, ignore_errors=True)
            elif working_copy_path:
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
