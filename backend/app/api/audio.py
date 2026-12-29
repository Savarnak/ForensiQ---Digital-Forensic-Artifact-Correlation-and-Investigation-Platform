"""
ForensiQ Multilingual AI Audio Forensics API Router.

Mounted under both `/api/audio` and `/api/v1/audio` via `app/api/router.py`.
Follows existing ForensiQ JWT authentication, case-level IDOR authorization, rate limiting,
SHA-256 chain-of-custody verification, and tamper-evident audit logging conventions.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.auth import get_current_user
from app.core.database import get_db
from app.core.rate_limiter import check_rate_limit
from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence
from app.models.user import User
from app.schemas.audio import (
    AudioAnalysisDetailResponse,
    AudioAnalysisHistoryResponse,
    AudioAnalysisResponse,
    AudioAnalysisSummary,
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


_SENSITIVE_METADATA_KEYS = frozenset({
    "speaker_embeddings",
    "raw_embeddings",
    "embeddings",
    "executable",
    "python_executable",
    "runtime_executable",
    "runtime_path",
    "worker_script",
    "audio_path",
    "working_copy_path",
    "working_dir",
    "file_path",
    "stdout",
    "stderr",
    "command",
    "argv",
    "api_key",
    "access_token",
    "refresh_token",
    "token",
    "secret",
    "password",
})


_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\s]+\\)*[^\\/:*?\"<>|\r\n\s]*|[A-Za-z]:/(?:[^/:*?\"<>|\r\n\s]+/)+[^/:*?\"<>|\r\n\s]*")
_POSIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9:/])/(?:home|Users|tmp|var|opt|root)/[^\s\"',;)]+")
_CREDENTIAL_RE = re.compile(
    r"(?i)(Bearer\s+[A-Za-z0-9._\-]+|"
    r"hf_[A-Za-z0-9]{10,}|"
    r"AIza[A-Za-z0-9_\-]{10,}|"
    r"sk-[A-Za-z0-9_\-]{10,}|"
    r"(?:api[_-]?key|password|secret|token)\s*[:=]\s*[^\s,;\"']+)"
)


def _redact_sensitive_strings(text: str) -> str:
    """Redacts embedded local paths and credential/token patterns from free-text fields."""
    redacted = _CREDENTIAL_RE.sub("[REDACTED_CREDENTIAL]", text)
    redacted = _WIN_PATH_RE.sub("[REDACTED_PATH]", redacted)
    redacted = _POSIX_PATH_RE.sub("[REDACTED_PATH]", redacted)
    return redacted


def _sanitize_for_read_only_output(value: Any) -> Any:
    """Recursively strips raw embeddings, credentials, and internal/runtime path keys and strings."""
    if isinstance(value, str):
        return _redact_sensitive_strings(value)
    if isinstance(value, dict):
        return {
            k: _sanitize_for_read_only_output(v)
            for k, v in value.items()
            if str(k).lower() not in _SENSITIVE_METADATA_KEYS
        }
    if isinstance(value, list):
        return [_sanitize_for_read_only_output(item) for item in value]
    return value


def _build_safe_analysis_response(analysis: AudioAnalysis) -> AudioAnalysisResponse:
    resp = AudioAnalysisResponse.model_validate(analysis)
    resp.signal_metrics = _sanitize_for_read_only_output(resp.signal_metrics or {})
    resp.extracted_entities = _sanitize_for_read_only_output(resp.extracted_entities or {})
    resp.warnings = _sanitize_for_read_only_output(resp.warnings or [])
    if resp.error_message:
        resp.error_message = _redact_sensitive_strings(resp.error_message)
    return resp


@router.get("/analyses/{analysis_id}", response_model=AudioAnalysisDetailResponse)
async def get_audio_analysis_detail(
    analysis_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns a single persisted AudioAnalysis record with its analysis-scoped correlations."""
    res = await db.execute(select(AudioAnalysis).filter(AudioAnalysis.id == analysis_id))
    analysis = res.scalars().first()
    if not analysis:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audio analysis not found.")

    evidence = await _get_authorized_audio_evidence(db, analysis.evidence_id, current_user)
    if analysis.case_id != evidence.case_id or analysis.evidence_id != evidence.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Audio analysis does not match the authorized evidence record.",
        )

    latest_res = await db.execute(
        select(AudioAnalysis.id)
        .filter(
            AudioAnalysis.evidence_id == evidence.id,
            AudioAnalysis.case_id == evidence.case_id,
        )
        .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
        .limit(1)
    )
    latest_id = latest_res.scalars().first()

    c_res = await db.execute(
        select(AudioCorrelation)
        .filter(
            AudioCorrelation.analysis_id == analysis.id,
            AudioCorrelation.case_id == evidence.case_id,
            AudioCorrelation.source_evidence_id == evidence.id,
        )
        .order_by(AudioCorrelation.confidence.desc(), AudioCorrelation.id.asc())
    )
    correlations = list(c_res.scalars().all())

    return AudioAnalysisDetailResponse(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        file_name=evidence.file_name,
        hash_sha256=evidence.hash_sha256,
        is_latest=(analysis.id == latest_id),
        analysis=_build_safe_analysis_response(analysis),
        correlations=correlations,
        correlations_scope="ANALYSIS_SCOPED",
    )


@router.get("/{evidence_id}/analyses", response_model=AudioAnalysisHistoryResponse)
async def list_audio_analysis_history(
    evidence_id: str,
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns paginated, deterministically ordered AudioAnalysis history for an evidence item."""
    evidence = await _get_authorized_audio_evidence(db, evidence_id, current_user)

    total_res = await db.execute(
        select(func.count(AudioAnalysis.id)).filter(
            AudioAnalysis.evidence_id == evidence.id,
            AudioAnalysis.case_id == evidence.case_id,
        )
    )
    total = int(total_res.scalar() or 0)
    total_pages = max(1, (total + limit - 1) // limit) if total > 0 else 1

    latest_res = await db.execute(
        select(AudioAnalysis.id)
        .filter(
            AudioAnalysis.evidence_id == evidence.id,
            AudioAnalysis.case_id == evidence.case_id,
        )
        .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
        .limit(1)
    )
    latest_id = latest_res.scalars().first()

    offset = (page - 1) * limit
    an_res = await db.execute(
        select(AudioAnalysis)
        .filter(
            AudioAnalysis.evidence_id == evidence.id,
            AudioAnalysis.case_id == evidence.case_id,
        )
        .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = an_res.scalars().all()
    items = [
        AudioAnalysisSummary(
            id=row.id,
            evidence_id=row.evidence_id,
            case_id=row.case_id,
            status=row.status,
            requested_tasks=list(row.requested_tasks or []),
            created_by=row.created_by,
            created_at=row.created_at,
            completed_at=row.completed_at,
            total_execution_ms=row.total_execution_ms,
            asr_status=row.asr_status,
            diarization_status=row.diarization_status,
            event_status=row.event_status,
            detected_language=row.detected_language,
            speaker_count=row.speaker_count,
            events_count=len(row.audio_events or []),
            sha256_verified=bool(row.sha256_verified),
            has_error=bool(row.error_message),
            is_latest=(row.id == latest_id),
        )
        for row in rows
    ]

    return AudioAnalysisHistoryResponse(
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        total=total,
        page=page,
        limit=limit,
        total_pages=total_pages,
        items=items,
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
        .filter(
            AudioAnalysis.evidence_id == evidence_id,
            AudioAnalysis.case_id == evidence.case_id,
        )
        .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
    )
    analyses = an_res.scalars().all()
    latest = analyses[0] if analyses else None

    correlations: List[AudioCorrelation] = []
    if latest:
        c_res = await db.execute(
            select(AudioCorrelation)
            .filter(
                AudioCorrelation.analysis_id == latest.id,
                AudioCorrelation.case_id == evidence.case_id,
                AudioCorrelation.source_evidence_id == evidence.id,
            )
            .order_by(AudioCorrelation.confidence.desc(), AudioCorrelation.id.asc())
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
    analysis_id: Optional[str] = Query(None, description="Optional historical AudioAnalysis ID to export."),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Exports structured forensic audio investigation report for an authorized artifact."""
    evidence = await _get_authorized_audio_evidence(db, evidence_id, current_user)
    if analysis_id:
        an_res = await db.execute(
            select(AudioAnalysis).filter(
                AudioAnalysis.id == analysis_id,
                AudioAnalysis.evidence_id == evidence.id,
                AudioAnalysis.case_id == evidence.case_id,
            )
        )
        selected = an_res.scalars().first()
        if not selected:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Requested audio analysis was not found for this evidence item.",
            )
    else:
        an_res = await db.execute(
            select(AudioAnalysis)
            .filter(
                AudioAnalysis.evidence_id == evidence_id,
                AudioAnalysis.case_id == evidence.case_id,
            )
            .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
            .limit(1)
        )
        selected = an_res.scalars().first()
        if not selected:
            raise HTTPException(status_code=404, detail="No audio analysis found for this evidence item.")
    c_res = await db.execute(
        select(AudioCorrelation).filter(
            AudioCorrelation.analysis_id == selected.id,
            AudioCorrelation.case_id == evidence.case_id,
            AudioCorrelation.source_evidence_id == evidence.id,
        )
    )
    return _sanitize_for_read_only_output(
        build_audio_report(evidence, selected, list(c_res.scalars().all()))
    )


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
    Speaker comparison endpoint (currently unsupported under the approved
    Safetensors-only Community-1 worker architecture, which intentionally
    withholds raw speaker embeddings and keeps labels recording-local).
    Authorization checks for both evidence items remain strictly enforced.
    """
    await _get_authorized_audio_evidence(db, payload.evidence_id_a, current_user)
    await _get_authorized_audio_evidence(db, payload.evidence_id_b, current_user)

    return {
        "status": "CAPABILITY_UNAVAILABLE",
        "evidence_id_a": payload.evidence_id_a,
        "evidence_id_b": payload.evidence_id_b,
        "comparisons": [],
        "message": (
            "Cross-recording speaker comparison is unsupported under the approved "
            "Community-1 Safetensors-only architecture. Raw speaker embeddings are "
            "not exposed, anonymous labels are recording-local only, and unapproved "
            "legacy embedding fallbacks are disabled."
        ),
        "disclaimer": (
            "Anonymous speaker labels (e.g. SPEAKER_00) are not comparable across "
            "recordings and never establish personal identity."
        ),
    }
