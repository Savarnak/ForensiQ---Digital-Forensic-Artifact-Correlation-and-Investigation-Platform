"""
ForensiQ Multilingual AI Audio Forensics API Router.

Mounted under both `/api/audio` and `/api/v1/audio` via `app/api/router.py`.
Follows existing ForensiQ JWT authentication, case-level IDOR authorization, rate limiting,
SHA-256 chain-of-custody verification, and tamper-evident audit logging conventions.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.auth import get_current_user
from app.core.database import get_db
from app.core.rate_limiter import check_rate_limit
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence
from app.models.user import User
from app.schemas.audio import (
    AudioAnalysisResponse,
    AudioAnalyzeRequest,
    AudioComponentRequest,
    AudioCorrelationResponse,
    AudioCorrelationReviewRequest,
    AudioEvidenceResultsResponse,
    AudioSpeakerCompareRequest,
    AudioUploadResponse,
)
from app.services.audit_service import AuditService
from app.services.audio.audio_analysis_pipeline import AudioAnalysisPipeline
from app.services.audio.audio_preprocessing import (
    AUDIO_MIME_TYPES,
    enforce_duration_limit,
    inspect_audio_file,
    validate_audio_bytes,
)
from app.services.audio.audio_report_service import build_audio_report
from app.services.audio.diarization_service import cosine_similarity
from app.services.audio.model_registry import inspect_audio_models_status
from app.services.authorization_service import AuthorizationService
from app.services.evidence_service import EvidenceService

router = APIRouter(prefix="/audio", tags=["Audio Forensics"])


@router.get("/models/status", response_model=Dict[str, Any])
async def get_audio_models_status(
    current_user: User = Depends(get_current_user),
):
    """Returns truthful availability of local fine-tuned checkpoints and ML runtimes."""
    return inspect_audio_models_status()


@router.get("/cases/{case_id}/artifacts", response_model=List[Dict[str, Any]])
async def list_case_audio_artifacts(
    case_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Lists all AUDIO evidence items for an authorized case with latest analysis summary."""
    await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=current_user)
    ev_res = await db.execute(
        select(Evidence)
        .filter(Evidence.case_id == case_id, Evidence.file_type == "AUDIO")
        .order_by(Evidence.uploaded_at.desc())
    )
    items = ev_res.scalars().all()
    results = []
    for ev in items:
        an_res = await db.execute(
            select(AudioAnalysis)
            .filter(AudioAnalysis.evidence_id == ev.id)
            .order_by(AudioAnalysis.created_at.desc())
            .limit(1)
        )
        latest = an_res.scalars().first()
        results.append({
            "evidence_id": ev.id,
            "case_id": ev.case_id,
            "file_name": ev.file_name,
            "mime_type": ev.mime_type,
            "file_size_bytes": ev.file_size_bytes,
            "hash_sha256": ev.hash_sha256,
            "uploaded_at": ev.uploaded_at.isoformat() if ev.uploaded_at else None,
            "audio_metadata": (ev.extracted_metadata or {}).get("audio_metadata", {}),
            "latest_analysis_id": latest.id if latest else None,
            "latest_status": latest.status if latest else "NOT_ANALYZED",
            "detected_language": latest.detected_language if latest else None,
            "speaker_count": latest.speaker_count if latest else None,
            "events_count": len(latest.audio_events or []) if latest else 0,
        })
    return results


@router.post("/upload", response_model=AudioUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_audio_evidence(
    request: Request,
    case_id: str = Form(...),
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Validates audio format/magic bytes/size/duration, preserves master evidence read-only,
    computes SHA-256 hash, persists Evidence record, and records hash-chained audit event.
    """
    check_rate_limit(request, scope="audio:upload", max_requests=40, window_seconds=60)
    await AuthorizationService.get_authorized_case(
        db=db,
        case_id=case_id,
        user=current_user,
        require_investigator_ownership=True,
    )

    content = await file.read()
    validation = validate_audio_bytes(file.filename or "", content)
    await file.seek(0)

    evidence = await EvidenceService.upload_evidence(
        db=db,
        case_id=case_id,
        file_type="AUDIO",
        file=file,
    )

    # Inspect container metadata & enforce duration limit (read-only on resolved master file)
    resolved_path = await asyncio.to_thread(
        EvidenceService.resolve_accessible_path,
        evidence.file_path,
        evidence.file_name,
        evidence.id,
        evidence.hash_sha256,
    )
    info: Dict[str, Any] = {}
    if resolved_path:
        info = await asyncio.to_thread(inspect_audio_file, resolved_path)
        try:
            enforce_duration_limit(info.get("duration_sec"))
        except HTTPException:
            # Remove over-duration artifact to uphold policy cleanly
            EvidenceService.safe_remove_file(resolved_path)
            await db.delete(evidence)
            await db.commit()
            raise

    meta = dict(evidence.extracted_metadata or {})
    meta["audio_metadata"] = {
        "audio_format": info.get("audio_format") or validation["format"],
        "duration_sec": info.get("duration_sec"),
        "sample_rate": info.get("sample_rate"),
        "channels": info.get("channels"),
        "decoder": info.get("decoder"),
    }
    evidence.extracted_metadata = meta
    if not evidence.mime_type or evidence.mime_type == "application/octet-stream":
        evidence.mime_type = AUDIO_MIME_TYPES.get(validation["extension"], validation["mime_type"])
    await db.commit()
    await db.refresh(evidence)

    return AudioUploadResponse(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        file_name=evidence.file_name,
        file_type=evidence.file_type,
        mime_type=evidence.mime_type,
        file_size_bytes=evidence.file_size_bytes or str(len(content)),
        hash_sha256=evidence.hash_sha256 or "",
        duration_sec=info.get("duration_sec"),
        sample_rate=info.get("sample_rate"),
        channels=info.get("channels"),
        audio_format=info.get("audio_format") or validation["format"],
        uploaded_at=evidence.uploaded_at,
        message="Audio evidence uploaded, SHA-256 hashed, and stored read-only.",
    )


async def _get_authorized_audio_evidence(
    db: AsyncSession, evidence_id: str, user: User, write: bool = False
) -> Evidence:
    ev = await AuthorizationService.get_authorized_evidence(
        db=db,
        evidence_id=evidence_id,
        user=user,
        require_investigator_ownership=write,
    )
    if str(ev.file_type or "").upper() != "AUDIO":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Evidence '{evidence_id}' is type '{ev.file_type}', not 'AUDIO'.",
        )
    meta = ev.extracted_metadata or {}
    storage_policy = str(meta.get("storage_policy") or "").upper()
    storage_tier = str(meta.get("storage_tier") or "").upper()
    fpath = str(ev.file_path or "").strip()
    if (
        storage_policy == "RESTRICTED_LOCAL_ONLY"
        or storage_tier == "RESTRICTED_LOCAL_ONLY"
        or meta.get("restricted_local_only") is True
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Restricted local-only evidence cannot be accessed through audio endpoints.",
        )
    if fpath.lower().startswith("metadata-only://") or storage_tier == "METADATA_ONLY":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Metadata-only evidence has no physical audio file available for access.",
        )
    return ev


@router.post("/analyze", response_model=AudioAnalysisResponse)
async def analyze_audio_evidence(
    payload: AudioAnalyzeRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Runs unified audio forensics pipeline (ASR + diarization + event detection + correlation)."""
    check_rate_limit(request, scope="audio:analyze", max_requests=30, window_seconds=60)
    evidence = await _get_authorized_audio_evidence(db, payload.evidence_id, current_user, write=True)

    tasks: List[str] = []
    if payload.run_asr:
        tasks.append("transcribe")
    if payload.run_diarization:
        tasks.append("diarize")
    if payload.run_event_classification:
        tasks.append("classify")
    if payload.run_correlation:
        tasks.append("correlate")

    analysis = await AudioAnalysisPipeline.create_analysis_record(
        db=db,
        evidence=evidence,
        requested_tasks=tasks,
        actor=current_user.username,
    )

    kwargs = {
        "run_asr": payload.run_asr,
        "run_diarization": payload.run_diarization,
        "run_event_classification": payload.run_event_classification,
        "run_correlation": payload.run_correlation,
        "language_hint": payload.language_hint,
        "event_threshold": payload.event_threshold,
        "actor": current_user.username,
    }

    if payload.run_async:
        background_tasks.add_task(AudioAnalysisPipeline.execute_analysis_in_background, analysis.id, **kwargs)
        return analysis

    return await AudioAnalysisPipeline.execute_analysis(db, analysis.id, **kwargs)


@router.post("/transcribe", response_model=AudioAnalysisResponse)
async def transcribe_audio(
    payload: AudioComponentRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Runs multilingual ASR transcription only."""
    check_rate_limit(request, scope="audio:transcribe", max_requests=30, window_seconds=60)
    evidence = await _get_authorized_audio_evidence(db, payload.evidence_id, current_user, write=True)
    analysis = await AudioAnalysisPipeline.create_analysis_record(
        db, evidence, ["transcribe"], current_user.username
    )
    return await AudioAnalysisPipeline.execute_analysis(
        db,
        analysis.id,
        run_asr=True,
        run_diarization=False,
        run_event_classification=False,
        run_correlation=True,
        language_hint=payload.language_hint,
        actor=current_user.username,
    )


@router.post("/diarize", response_model=AudioAnalysisResponse)
async def diarize_audio(
    payload: AudioComponentRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Runs anonymous speaker diarization only (`Speaker 1`, `Speaker 2`, ...)."""
    check_rate_limit(request, scope="audio:diarize", max_requests=30, window_seconds=60)
    evidence = await _get_authorized_audio_evidence(db, payload.evidence_id, current_user, write=True)
    analysis = await AudioAnalysisPipeline.create_analysis_record(
        db, evidence, ["diarize"], current_user.username
    )
    return await AudioAnalysisPipeline.execute_analysis(
        db,
        analysis.id,
        run_asr=False,
        run_diarization=True,
        run_event_classification=False,
        run_correlation=False,
        actor=current_user.username,
    )


@router.post("/classify", response_model=AudioAnalysisResponse)
async def classify_audio_events(
    payload: AudioComponentRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Runs acoustic sound-event pattern detection only."""
    check_rate_limit(request, scope="audio:classify", max_requests=30, window_seconds=60)
    evidence = await _get_authorized_audio_evidence(db, payload.evidence_id, current_user, write=True)
    analysis = await AudioAnalysisPipeline.create_analysis_record(
        db, evidence, ["classify"], current_user.username
    )
    return await AudioAnalysisPipeline.execute_analysis(
        db,
        analysis.id,
        run_asr=False,
        run_diarization=False,
        run_event_classification=True,
        run_correlation=True,
        event_threshold=payload.event_threshold,
        actor=current_user.username,
    )


@router.get("/{evidence_id}/results", response_model=AudioEvidenceResultsResponse)
async def get_audio_results(
    evidence_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns integrity verification, latest analysis, correlations, and model statuses."""
    evidence = await _get_authorized_audio_evidence(db, evidence_id, current_user)
    integrity = await EvidenceService.verify_evidence_integrity(db, evidence_id)

    an_res = await db.execute(
        select(AudioAnalysis)
        .filter(AudioAnalysis.evidence_id == evidence_id)
        .order_by(AudioAnalysis.created_at.desc())
    )
    analyses = an_res.scalars().all()
    latest = analyses[0] if analyses else None

    correlations: List[AudioCorrelation] = []
    if latest:
        c_res = await db.execute(
            select(AudioCorrelation)
            .filter(AudioCorrelation.analysis_id == latest.id)
            .order_by(AudioCorrelation.confidence.desc())
        )
        correlations = list(c_res.scalars().all())

    return AudioEvidenceResultsResponse(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        file_name=evidence.file_name,
        hash_sha256=evidence.hash_sha256,
        integrity_verified=bool(integrity.get("is_intact")),
        latest_analysis=latest,
        analyses_count=len(analyses),
        correlations=correlations,
        models_status=inspect_audio_models_status(),
    )


@router.get("/{evidence_id}/stream")
async def stream_audio_evidence(
    evidence_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Authenticated streaming endpoint for synchronized frontend playback (never public)."""
    evidence = await _get_authorized_audio_evidence(db, evidence_id, current_user)
    resolved = await asyncio.to_thread(
        EvidenceService.resolve_accessible_path,
        evidence.file_path,
        evidence.file_name,
        evidence.id,
        evidence.hash_sha256,
    )
    if not resolved:
        raise HTTPException(status_code=404, detail="Audio evidence file missing from storage.")
    return FileResponse(
        path=resolved,
        media_type=evidence.mime_type or "audio/wav",
        filename=evidence.file_name,
    )


@router.get("/{evidence_id}/report", response_model=Dict[str, Any])
async def export_audio_report(
    evidence_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Exports structured forensic audio investigation report for an authorized artifact."""
    evidence = await _get_authorized_audio_evidence(db, evidence_id, current_user)
    an_res = await db.execute(
        select(AudioAnalysis)
        .filter(AudioAnalysis.evidence_id == evidence_id)
        .order_by(AudioAnalysis.created_at.desc())
        .limit(1)
    )
    latest = an_res.scalars().first()
    if not latest:
        raise HTTPException(status_code=404, detail="No audio analysis found for this evidence item.")
    c_res = await db.execute(
        select(AudioCorrelation).filter(AudioCorrelation.analysis_id == latest.id)
    )
    return build_audio_report(evidence, latest, list(c_res.scalars().all()))


@router.post("/correlations/{correlation_id}/review", response_model=AudioCorrelationResponse)
async def review_audio_correlation(
    correlation_id: str,
    payload: AudioCorrelationReviewRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Investigator-in-the-loop verification of an audio evidence correlation."""
    res = await db.execute(select(AudioCorrelation).filter(AudioCorrelation.id == correlation_id))
    corr = res.scalars().first()
    if not corr:
        raise HTTPException(status_code=404, detail="Audio correlation not found.")

    await AuthorizationService.get_authorized_case(
        db=db,
        case_id=corr.case_id,
        user=current_user,
        require_investigator_ownership=True,
    )
    corr.verification_status = payload.status
    corr.reviewer_notes = payload.reviewer_notes
    corr.reviewed_by = current_user.username
    corr.reviewed_at = datetime.utcnow()

    await AuditService.record_event(
        db=db,
        case_id=corr.case_id,
        event_type="AUDIO_CORRELATION_REVIEWED",
        actor=current_user.username,
        details={
            "correlation_id": corr.id,
            "new_status": corr.verification_status,
            "method": corr.correlation_method,
            "notes": payload.reviewer_notes,
        },
    )
    await db.commit()
    await db.refresh(corr)
    return corr


@router.post("/compare-speakers", response_model=Dict[str, Any])
async def compare_anonymous_speakers(
    payload: AudioSpeakerCompareRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Compares anonymous speaker embeddings across two audio recordings via cosine similarity.
    Strictly reports acoustic similarity — NEVER real-world identity confirmation.
    """
    await _get_authorized_audio_evidence(db, payload.evidence_id_a, current_user)
    await _get_authorized_audio_evidence(db, payload.evidence_id_b, current_user)

    async def _latest_embs(ev_id: str) -> Dict[str, List[float]]:
        r = await db.execute(
            select(AudioAnalysis)
            .filter(AudioAnalysis.evidence_id == ev_id)
            .order_by(AudioAnalysis.created_at.desc())
            .limit(1)
        )
        an = r.scalars().first()
        return dict(an.speaker_embeddings or {}) if an else {}

    embs_a = await _latest_embs(payload.evidence_id_a)
    embs_b = await _latest_embs(payload.evidence_id_b)

    if not embs_a or not embs_b:
        return {
            "status": "EMBEDDINGS_UNAVAILABLE",
            "comparisons": [],
            "message": "Speaker embeddings are not available for one or both recordings. Run diarization with an embedding-capable backend (e.g. SpeechBrain ECAPA-TDNN).",
            "disclaimer": "Similarity scores compare anonymous acoustic clusters only and require independent validation.",
        }

    keys_a = [payload.speaker_label_a] if payload.speaker_label_a else sorted(embs_a.keys())
    keys_b = [payload.speaker_label_b] if payload.speaker_label_b else sorted(embs_b.keys())

    comparisons = []
    for ka in keys_a:
        for kb in keys_b:
            if ka in embs_a and kb in embs_b:
                sim = cosine_similarity(embs_a[ka], embs_b[kb])
                if sim is not None:
                    comparisons.append({
                        "speaker_a": ka,
                        "speaker_b": kb,
                        "cosine_similarity": sim,
                        "interpretation": "acoustic_similarity_unverified",
                    })
    comparisons.sort(key=lambda c: c["cosine_similarity"], reverse=True)
    return {
        "status": "COMPLETED",
        "evidence_id_a": payload.evidence_id_a,
        "evidence_id_b": payload.evidence_id_b,
        "comparisons": comparisons,
        "disclaimer": "Cosine similarity reflects acoustic cluster proximity only, NOT confirmed real-world speaker identity.",
    }
