"""
M8C.7A — Read-only Audio Forensic Observation Normalization Adapter.

Converts existing persisted `AudioAnalysis` and `AudioCorrelation` records into
typed `AudioForensicObservation` objects (adaptable to `NormalizedForensicEvent`)
without invoking ML models, accessing raw audio files, calling external services,
or mutating the database.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.user import User
from app.services.audio.observation_schema import (
    AudioCorrelationReference,
    AudioForensicObservation,
    AudioObservationBundle,
    AudioRecordingTimeAnchor,
    ObservationIntegrityStatus,
    ObservationVerificationStatus,
    TimestampReliability,
    deterministic_audio_observation_id,
)
from app.services.authorization_service import AuthorizationService
from app.services.evidence_service import EvidenceService

_DURATION_TOLERANCE_SEC = 0.05

_COMMON_ASR_LIMITATIONS = [
    "Machine-generated speech transcript; requires independent human verification.",
    "Chunk-level offsets only; word-level and sentence-level timestamps are not generated.",
]
_COMMON_DIARIZATION_LIMITATIONS = [
    "Anonymous acoustic speaker label only; does not establish personal identity or gender.",
    "Speaker labels are recording-scoped and must not be matched across recordings.",
]
_COMMON_AST_LIMITATIONS = [
    "Unconfirmed acoustic pattern detection; does not prove a real-world event occurred.",
    "Model score is an uncalibrated classifier output, not a calibrated probability or forensic confidence.",
]
_LEGACY_PROVENANCE_LIMITATION = (
    "Legacy analysis record lacks complete worker provenance; no metadata was invented."
)


def _normalize_sha256(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    s = str(value).strip()
    return s.upper() if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s) else None


def _is_valid_offset_pair(
    start_raw: Any,
    end_raw: Any,
    audio_duration_sec: Optional[float],
) -> Tuple[bool, Optional[float], Optional[float], Optional[str]]:
    """Validates start/end relative offsets strictly without repairing malformed values."""
    if start_raw is None or end_raw is None:
        return False, None, None, "MISSING_OFFSET"
    try:
        start = float(start_raw)
        end = float(end_raw)
    except (TypeError, ValueError):
        return False, None, None, "NON_NUMERIC_OFFSET"
    if not math.isfinite(start) or not math.isfinite(end):
        return False, None, None, "NON_FINITE_OFFSET"
    if start < 0.0 or end < 0.0:
        return False, None, None, "NEGATIVE_OFFSET"
    if end < start:
        return False, None, None, "END_BEFORE_START"
    if audio_duration_sec is not None and end > audio_duration_sec + _DURATION_TOLERANCE_SEC:
        return False, None, None, "EXCEEDS_AUDIO_DURATION"
    return True, round(start, 6), round(end, 6), None


def _intervals_overlap(a_start: float, a_end: float, b_start: float, b_end: float) -> bool:
    return min(a_end, b_end) > max(a_start, b_start)


def _resolve_absolute_timing(
    start_sec: float,
    end_sec: float,
    anchor: Optional[AudioRecordingTimeAnchor],
) -> Tuple[Optional[str], Optional[str], str, TimestampReliability]:
    if anchor is not None and anchor.verified:
        return (
            anchor.compute_absolute_iso(start_sec),
            anchor.compute_absolute_iso(end_sec),
            anchor.source,
            "VERIFIED_ABSOLUTE",
        )
    return (
        None,
        None,
        "AUDIO_RELATIVE_OFFSET",
        "UNKNOWN_ABSOLUTE",
    )


def validate_audio_evidence_access(evidence: Evidence, *, case_id: Optional[str] = None) -> None:
    """
    Enforces case scoping, AUDIO file type, and blocks restricted local-only and
    metadata-only evidence consistently with `app/api/audio.py` and `EvidenceService`.
    """
    if case_id is not None and str(evidence.case_id) != str(case_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-case evidence access denied.",
        )
    if str(evidence.file_type or "").upper() != "AUDIO":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Evidence '{evidence.id}' is type '{evidence.file_type}', not 'AUDIO'.",
        )
    meta = evidence.extracted_metadata if isinstance(evidence.extracted_metadata, dict) else {}
    storage_policy = str(meta.get("storage_policy") or "").upper()
    storage_tier = str(meta.get("storage_tier") or "").upper()
    if (
        storage_policy == "RESTRICTED_LOCAL_ONLY"
        or storage_tier == "RESTRICTED_LOCAL_ONLY"
        or meta.get("restricted_local_only") is True
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Restricted local-only evidence cannot be projected into audio observations.",
        )
    if EvidenceService.is_metadata_only_evidence(
        {"file_path": evidence.file_path, "extracted_metadata": meta}
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Metadata-only evidence has no physical audio file available for observation projection.",
        )


def extract_recording_time_anchor(evidence: Evidence) -> Optional[AudioRecordingTimeAnchor]:
    """
    Extracts an explicit, verified recording-start anchor ONLY if present in
    `evidence.extracted_metadata['recording_time_anchor']`.
    Never substitutes upload time, analysis creation time, or file mtime.
    """
    meta = evidence.extracted_metadata if isinstance(evidence.extracted_metadata, dict) else {}
    raw = meta.get("recording_time_anchor")
    if not isinstance(raw, dict):
        return None
    if raw.get("verified") is not True:
        return None
    return AudioRecordingTimeAnchor.model_validate(raw)


def _check_evidence_integrity(
    analysis: AudioAnalysis,
    evidence: Evidence,
    worker_meta: Optional[Dict[str, Any]] = None,
) -> Tuple[ObservationIntegrityStatus, Optional[str]]:
    ev_sha = _normalize_sha256(evidence.hash_sha256)
    an_sha = _normalize_sha256(analysis.sha256_hash)
    if ev_sha and an_sha and ev_sha != an_sha:
        return "MISMATCH", an_sha
    # Cross-check worker-level input hashes if recorded in signal_metrics
    expected_sha = ev_sha or an_sha
    if isinstance(worker_meta, dict):
        wm_sha = _normalize_sha256(worker_meta.get("input_audio_sha256"))
        if wm_sha and expected_sha and wm_sha != expected_sha:
            return "MISMATCH", wm_sha
        workers = worker_meta.get("workers") if isinstance(worker_meta.get("workers"), dict) else {}
        for w_val in workers.values():
            if isinstance(w_val, dict):
                w_sha = _normalize_sha256(w_val.get("input_audio_sha256"))
                if w_sha and expected_sha and w_sha != expected_sha:
                    return "MISMATCH", w_sha
    if ev_sha is None and an_sha is None:
        return "MISSING", None
    # Only report VERIFIED when BOTH stored hashes exist, match, AND analysis.sha256_verified is True
    if ev_sha and an_sha and ev_sha == an_sha and bool(analysis.sha256_verified):
        return "VERIFIED", ev_sha
    return "UNVERIFIED", ev_sha or an_sha


class AudioObservationAdapter:
    """Read-only adapter projecting persisted AudioAnalysis rows into normalized observations."""

    @classmethod
    def project_analysis(
        cls,
        *,
        analysis: AudioAnalysis,
        evidence: Evidence,
        source_finding_id: Optional[str] = None,
        correlations: Optional[List[AudioCorrelation]] = None,
        recording_anchor: Optional[AudioRecordingTimeAnchor] = None,
        include_exclusive_diarization: bool = False,
        selection_policy: str = "EXPLICIT_ANALYSIS_ID",
    ) -> AudioObservationBundle:
        """
        Pure synchronous projection of one persisted `AudioAnalysis` record.
        Performs zero DB writes, zero ML calls, and zero filesystem/network I/O.
        """
        validate_audio_evidence_access(evidence, case_id=analysis.case_id)
        if str(analysis.evidence_id) != str(evidence.id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Audio analysis does not belong to the requested evidence record.",
            )

        signal_metrics = analysis.signal_metrics if isinstance(analysis.signal_metrics, dict) else {}
        worker_meta = (
            signal_metrics.get("audio_worker_analysis")
            if isinstance(signal_metrics.get("audio_worker_analysis"), dict)
            else None
        )
        integrity_status, input_sha256 = _check_evidence_integrity(analysis, evidence, worker_meta=worker_meta)
        if integrity_status == "MISMATCH":
            raise ValueError(
                f"Evidence SHA-256 mismatch between analysis '{analysis.id}' and evidence '{evidence.id}'."
            )

        # Resolve anchor ONLY from an explicit out-of-band server-trusted anchor.
        # Metadata-supplied `recording_time_anchor` entries are NEVER auto-promoted
        # to VERIFIED_ABSOLUTE inside AudioForensicObservation or AudioEntityMention.
        anchor = recording_anchor if (recording_anchor is not None and recording_anchor.verified) else None
        unverified_meta_anchor: Optional[str] = None
        if anchor is None:
            meta_dict = evidence.extracted_metadata if isinstance(evidence.extracted_metadata, dict) else {}
            raw_anchor = meta_dict.get("recording_time_anchor")
            if isinstance(raw_anchor, dict) and raw_anchor.get("recording_start_utc"):
                unverified_meta_anchor = str(raw_anchor.get("recording_start_utc"))

        an_status = str(analysis.status or "").upper()
        workers_dict = (
            worker_meta.get("workers")
            if (worker_meta and isinstance(worker_meta.get("workers"), dict))
            else {}
        )

        # Determine whether this analysis carries complete worker provenance or is legacy
        legacy_provenance = worker_meta is None
        verification_status: ObservationVerificationStatus = (
            "LEGACY_UNVERIFIED" if legacy_provenance else "MACHINE_GENERATED_UNVERIFIED"
        )

        warnings: List[str] = []
        excluded_items: List[Dict[str, Any]] = []
        missing_modalities: List[str] = []
        observations: List[AudioForensicObservation] = []

        if legacy_provenance:
            warnings.append(_LEGACY_PROVENANCE_LIMITATION)

        # Failed / incomplete lifecycle states produce NO successful observations
        if an_status == "FAILED":
            warnings.append("Failed audio analysis produced no valid forensic observations.")
            return AudioObservationBundle(
                case_id=analysis.case_id,
                evidence_id=evidence.id,
                analysis_id=analysis.id,
                analysis_status=an_status,
                source_finding_id=source_finding_id,
                input_evidence_sha256=input_sha256,
                integrity_status=integrity_status,
                selection_policy=selection_policy,
                legacy_provenance=legacy_provenance,
                is_complete=False,
                observations=[],
                correlation_references=cls._project_correlations(analysis, correlations or []),
                missing_modalities=["whisper", "community1", "ast"],
                excluded_items=[],
                warnings=warnings,
            )

        if an_status not in ("COMPLETED", "PARTIAL"):
            warnings.append(f"Audio analysis status '{an_status}' is not finalized; no observations projected.")
            return AudioObservationBundle(
                case_id=analysis.case_id,
                evidence_id=evidence.id,
                analysis_id=analysis.id,
                analysis_status=an_status,
                source_finding_id=source_finding_id,
                input_evidence_sha256=input_sha256,
                integrity_status=integrity_status,
                selection_policy=selection_policy,
                legacy_provenance=legacy_provenance,
                is_complete=False,
                observations=[],
                correlation_references=[],
                missing_modalities=["whisper", "community1", "ast"],
                excluded_items=[],
                warnings=warnings,
            )

        audio_duration_sec: Optional[float] = None
        if analysis.duration_sec is not None:
            try:
                d_val = float(analysis.duration_sec)
                if math.isfinite(d_val) and d_val >= 0.0:
                    audio_duration_sec = d_val
            except (TypeError, ValueError):
                audio_duration_sec = None

        # ------------------------------------------------------------------
        # 1. Whisper ASR transcript chunks
        # ------------------------------------------------------------------
        asr_status = str(analysis.asr_status or "NOT_RUN").upper()
        if asr_status == "COMPLETED":
            w_info = workers_dict.get("whisper") if isinstance(workers_dict.get("whisper"), dict) else {}
            w_res = w_info.get("results") if isinstance(w_info.get("results"), dict) else {}
            w_model = w_info.get("model_id") or analysis.asr_model_name
            w_rev = w_info.get("model_revision") or analysis.asr_model_version
            w_prov = str(w_info.get("model_provenance") or ("unknown" if legacy_provenance else "unknown"))
            w_prec = str(w_res.get("timestamp_precision") or "chunk_level_30s")

            aligned_chunks = (
                worker_meta.get("aligned_transcript_chunks")
                if (worker_meta and isinstance(worker_meta.get("aligned_transcript_chunks"), list))
                else None
            )
            raw_segments = (
                aligned_chunks
                if aligned_chunks is not None
                else (analysis.transcript_segments if isinstance(analysis.transcript_segments, list) else [])
            )
            if not raw_segments and (analysis.full_transcript or "").strip():
                warnings.append("Whisper COMPLETED with full_transcript but no chunk-level segments.")

            for idx, seg in enumerate(raw_segments):
                if not isinstance(seg, dict):
                    excluded_items.append({"modality": "whisper", "index": idx, "reason": "INVALID_SEGMENT_TYPE"})
                    continue
                text = str(seg.get("text") or "")
                if not text.strip():
                    excluded_items.append({"modality": "whisper", "index": idx, "reason": "EMPTY_TRANSCRIPT_CHUNK"})
                    continue
                ok, start_s, end_s, err = _is_valid_offset_pair(
                    seg.get("start_sec"), seg.get("end_sec"), audio_duration_sec
                )
                if not ok or start_s is None or end_s is None:
                    excluded_items.append({"modality": "whisper", "index": idx, "reason": err})
                    continue

                abs_s, abs_e, ts_src, ts_rel = _resolve_absolute_timing(start_s, end_s, anchor)
                seg_id = f"whisper-chunk-{idx}"
                lims = list(_COMMON_ASR_LIMITATIONS)
                if legacy_provenance or not w_model:
                    lims.append(_LEGACY_PROVENANCE_LIMITATION)
                if abs_s is None:
                    lims.append("Absolute wall-clock recording time is unknown; offsets are relative to audio start.")

                candidates = seg.get("candidate_speakers") if isinstance(seg.get("candidate_speakers"), list) else []
                obs_id = deterministic_audio_observation_id(
                    case_id=analysis.case_id,
                    evidence_id=evidence.id,
                    analysis_id=analysis.id,
                    observation_type="AUDIO_TRANSCRIPT_CHUNK",
                    source_segment_id=seg_id,
                )
                observations.append(
                    AudioForensicObservation(
                        observation_id=obs_id,
                        case_id=analysis.case_id,
                        evidence_id=evidence.id,
                        audio_analysis_id=analysis.id,
                        source_finding_id=source_finding_id,
                        observation_type="AUDIO_TRANSCRIPT_CHUNK",
                        source_model=w_model,
                        source_model_revision=w_rev,
                        model_provenance=w_prov,
                        input_evidence_sha256=input_sha256,
                        integrity_status=integrity_status,
                        start_offset_sec=start_s,
                        end_offset_sec=end_s,
                        duration_sec=round(end_s - start_s, 6),
                        audio_duration_sec=audio_duration_sec,
                        absolute_start_timestamp=abs_s,
                        absolute_end_timestamp=abs_e,
                        timestamp_source=ts_src,
                        timestamp_reliability=ts_rel,
                        timestamp_precision=w_prec,
                        transcript_text=text,
                        detected_language=analysis.detected_language or w_res.get("detected_language"),
                        language_probability=analysis.language_probability,
                        candidate_speakers=candidates,
                        source_segment_id=seg_id,
                        verification_status=verification_status,
                        analysis_status=an_status,  # type: ignore[arg-type]
                        limitations=lims,
                        metadata={
                            "chunk_index": idx,
                            "speaker_attribution": seg.get("speaker_attribution"),
                        },
                    )
                )
        else:
            missing_modalities.append("whisper")

        # ------------------------------------------------------------------
        # 2. Community-1 speaker diarization segments (anonymous only)
        # ------------------------------------------------------------------
        diar_status = str(analysis.diarization_status or "NOT_RUN").upper()
        if diar_status == "COMPLETED":
            c_info = workers_dict.get("community1") if isinstance(workers_dict.get("community1"), dict) else {}
            c_res = c_info.get("results") if isinstance(c_info.get("results"), dict) else {}
            c_model = c_info.get("model_id") or analysis.diarization_model_name
            c_rev = c_info.get("model_revision") or analysis.diarization_model_version
            c_prov = str(c_info.get("model_provenance") or ("unknown" if legacy_provenance else "unknown"))
            c_prec = str(c_res.get("timestamp_precision") or "segment_level")

            overlaps_raw = c_res.get("overlaps") if isinstance(c_res.get("overlaps"), list) else []
            overlap_intervals: List[Tuple[float, float]] = []
            for ov in overlaps_raw:
                if isinstance(ov, dict):
                    ok, os_s, oe_s, _ = _is_valid_offset_pair(ov.get("start_sec"), ov.get("end_sec"), audio_duration_sec)
                    if ok and os_s is not None and oe_s is not None:
                        overlap_intervals.append((os_s, oe_s))

            reg_segments = (
                c_res.get("segments")
                if isinstance(c_res.get("segments"), list)
                else (analysis.speaker_segments if isinstance(analysis.speaker_segments, list) else [])
            )
            excl_segments = c_res.get("exclusive_segments") if isinstance(c_res.get("exclusive_segments"), list) else []

            def _emit_diar_segments(segs: List[Any], repr_name: str, counts_independent: bool) -> None:
                for idx, seg in enumerate(segs):
                    if not isinstance(seg, dict):
                        excluded_items.append({"modality": "community1", "repr": repr_name, "index": idx, "reason": "INVALID_SEGMENT_TYPE"})
                        continue
                    speaker = str(seg.get("speaker") or "").strip()
                    if not speaker:
                        excluded_items.append({"modality": "community1", "repr": repr_name, "index": idx, "reason": "MISSING_SPEAKER_LABEL"})
                        continue
                    ok, start_s, end_s, err = _is_valid_offset_pair(
                        seg.get("start_sec"), seg.get("end_sec"), audio_duration_sec
                    )
                    if not ok or start_s is None or end_s is None:
                        excluded_items.append({"modality": "community1", "repr": repr_name, "index": idx, "reason": err})
                        continue
                    if end_s == start_s:
                        excluded_items.append({"modality": "community1", "repr": repr_name, "index": idx, "reason": "ZERO_DURATION_SEGMENT"})
                        continue

                    is_ov = bool(seg.get("overlap")) or any(
                        _intervals_overlap(start_s, end_s, os_s, oe_s) for os_s, oe_s in overlap_intervals
                    )
                    abs_s, abs_e, ts_src, ts_rel = _resolve_absolute_timing(start_s, end_s, anchor)
                    seg_id = f"diar-{repr_name.lower()}-{idx}"
                    lims = list(_COMMON_DIARIZATION_LIMITATIONS)
                    if not counts_independent:
                        lims.append("Exclusive diarization view; must NOT be counted as independent evidence alongside regular diarization.")
                    if legacy_provenance or not c_model:
                        lims.append(_LEGACY_PROVENANCE_LIMITATION)
                    if abs_s is None:
                        lims.append("Absolute wall-clock recording time is unknown; offsets are relative to audio start.")

                    obs_id = deterministic_audio_observation_id(
                        case_id=analysis.case_id,
                        evidence_id=evidence.id,
                        analysis_id=analysis.id,
                        observation_type="AUDIO_SPEAKER_SEGMENT",
                        source_segment_id=seg_id,
                        representation=repr_name,
                    )
                    observations.append(
                        AudioForensicObservation(
                            observation_id=obs_id,
                            case_id=analysis.case_id,
                            evidence_id=evidence.id,
                            audio_analysis_id=analysis.id,
                            source_finding_id=source_finding_id,
                            observation_type="AUDIO_SPEAKER_SEGMENT",
                            source_model=c_model,
                            source_model_revision=c_rev,
                            model_provenance=c_prov,
                            input_evidence_sha256=input_sha256,
                            integrity_status=integrity_status,
                            start_offset_sec=start_s,
                            end_offset_sec=end_s,
                            duration_sec=round(end_s - start_s, 6),
                            audio_duration_sec=audio_duration_sec,
                            absolute_start_timestamp=abs_s,
                            absolute_end_timestamp=abs_e,
                            timestamp_source=ts_src,
                            timestamp_reliability=ts_rel,
                            timestamp_precision=c_prec,
                            speaker_label=speaker,
                            segment_representation=repr_name,  # type: ignore[arg-type]
                            is_overlap=is_ov,
                            counts_as_independent_evidence=counts_independent,
                            source_segment_id=seg_id,
                            verification_status=verification_status,
                            analysis_status=an_status,  # type: ignore[arg-type]
                            limitations=lims,
                            metadata={"segment_index": idx},
                        )
                    )

            _emit_diar_segments(reg_segments, "REGULAR", counts_independent=True)
            if include_exclusive_diarization and excl_segments:
                _emit_diar_segments(excl_segments, "EXCLUSIVE", counts_independent=False)
        else:
            missing_modalities.append("community1")

        # ------------------------------------------------------------------
        # 3. AST acoustic event windows (uncalibrated scores)
        # ------------------------------------------------------------------
        event_status = str(analysis.event_status or "NOT_RUN").upper()
        if event_status == "COMPLETED":
            a_info = workers_dict.get("ast") if isinstance(workers_dict.get("ast"), dict) else {}
            a_res = a_info.get("results") if isinstance(a_info.get("results"), dict) else {}
            a_model = a_info.get("model_id") or analysis.event_model_name
            a_rev = a_info.get("model_revision") or analysis.event_model_version
            a_prov = str(a_info.get("model_provenance") or ("unknown" if legacy_provenance else "unknown"))
            a_prec = str(a_res.get("timestamp_precision") or "window_level")
            default_thr = a_res.get("threshold")

            windows = a_res.get("windows") if isinstance(a_res.get("windows"), list) else []
            if windows:
                for w_idx, win in enumerate(windows):
                    if not isinstance(win, dict):
                        excluded_items.append({"modality": "ast", "window_index": w_idx, "reason": "INVALID_WINDOW_TYPE"})
                        continue
                    ok, start_s, end_s, err = _is_valid_offset_pair(
                        win.get("start_sec"), win.get("end_sec"), audio_duration_sec
                    )
                    if not ok or start_s is None or end_s is None:
                        excluded_items.append({"modality": "ast", "window_index": w_idx, "reason": err})
                        continue
                    thr = win.get("threshold", default_thr)
                    all_scores = win.get("scores") if isinstance(win.get("scores"), dict) else {}
                    detected = win.get("detected_events") if isinstance(win.get("detected_events"), list) else []

                    for e_idx, ev_item in enumerate(detected):
                        if not isinstance(ev_item, dict):
                            continue
                        label = str(ev_item.get("label") or "").strip()
                        if not label:
                            continue
                        raw_score = ev_item.get("score")
                        if raw_score is None:
                            continue
                        try:
                            score = float(raw_score)
                        except (TypeError, ValueError):
                            excluded_items.append({"modality": "ast", "window_index": w_idx, "reason": "INVALID_SCORE"})
                            continue
                        if not math.isfinite(score) or score < 0.0 or score > 1.0:
                            excluded_items.append({"modality": "ast", "window_index": w_idx, "reason": "OUT_OF_RANGE_SCORE"})
                            continue

                        abs_s, abs_e, ts_src, ts_rel = _resolve_absolute_timing(start_s, end_s, anchor)
                        win_idx = win.get("window_index", w_idx)
                        seg_id = f"ast-win-{win_idx}-{label}"
                        lims = list(_COMMON_AST_LIMITATIONS)
                        if legacy_provenance or not a_model:
                            lims.append(_LEGACY_PROVENANCE_LIMITATION)
                        if abs_s is None:
                            lims.append("Absolute wall-clock recording time is unknown; offsets are relative to audio start.")

                        obs_id = deterministic_audio_observation_id(
                            case_id=analysis.case_id,
                            evidence_id=evidence.id,
                            analysis_id=analysis.id,
                            observation_type="AUDIO_ACOUSTIC_EVENT",
                            source_segment_id=seg_id,
                        )
                        observations.append(
                            AudioForensicObservation(
                                observation_id=obs_id,
                                case_id=analysis.case_id,
                                evidence_id=evidence.id,
                                audio_analysis_id=analysis.id,
                                source_finding_id=source_finding_id,
                                observation_type="AUDIO_ACOUSTIC_EVENT",
                                source_model=a_model,
                                source_model_revision=a_rev,
                                model_provenance=a_prov,
                                input_evidence_sha256=input_sha256,
                                integrity_status=integrity_status,
                                start_offset_sec=start_s,
                                end_offset_sec=end_s,
                                duration_sec=round(end_s - start_s, 6),
                                audio_duration_sec=audio_duration_sec,
                                absolute_start_timestamp=abs_s,
                                absolute_end_timestamp=abs_e,
                                timestamp_source=ts_src,
                                timestamp_reliability=ts_rel,
                                timestamp_precision=a_prec,
                                event_label=label,
                                model_score=score,
                                classification_threshold=float(thr) if thr is not None else None,
                                all_class_scores={k: float(v) for k, v in all_scores.items()},
                                source_segment_id=seg_id,
                                verification_status=verification_status,
                                analysis_status=an_status,  # type: ignore[arg-type]
                                limitations=lims,
                                metadata={"window_index": win_idx, "class_id": ev_item.get("class_id")},
                            )
                        )
            else:
                # Legacy fallback to analysis.audio_events when worker windows are unavailable
                legacy_events = analysis.audio_events if isinstance(analysis.audio_events, list) else []
                for idx, ev_item in enumerate(legacy_events):
                    if not isinstance(ev_item, dict):
                        continue
                    label = str(ev_item.get("label") or "").strip()
                    if not label:
                        continue
                    ok, start_s, end_s, err = _is_valid_offset_pair(
                        ev_item.get("start_sec"), ev_item.get("end_sec"), audio_duration_sec
                    )
                    if not ok or start_s is None or end_s is None:
                        excluded_items.append({"modality": "ast", "index": idx, "reason": err})
                        continue
                    raw_score = ev_item.get("score", ev_item.get("confidence"))
                    if raw_score is None:
                        continue
                    try:
                        score = float(raw_score)
                    except (TypeError, ValueError):
                        excluded_items.append({"modality": "ast", "index": idx, "reason": "INVALID_SCORE"})
                        continue
                    if not math.isfinite(score) or score < 0.0 or score > 1.0:
                        excluded_items.append({"modality": "ast", "index": idx, "reason": "OUT_OF_RANGE_SCORE"})
                        continue
                    abs_s, abs_e, ts_src, ts_rel = _resolve_absolute_timing(start_s, end_s, anchor)
                    seg_id = f"ast-legacy-{idx}-{label}"
                    lims = list(_COMMON_AST_LIMITATIONS) + [_LEGACY_PROVENANCE_LIMITATION]
                    if abs_s is None:
                        lims.append("Absolute wall-clock recording time is unknown; offsets are relative to audio start.")
                    obs_id = deterministic_audio_observation_id(
                        case_id=analysis.case_id,
                        evidence_id=evidence.id,
                        analysis_id=analysis.id,
                        observation_type="AUDIO_ACOUSTIC_EVENT",
                        source_segment_id=seg_id,
                    )
                    observations.append(
                        AudioForensicObservation(
                            observation_id=obs_id,
                            case_id=analysis.case_id,
                            evidence_id=evidence.id,
                            audio_analysis_id=analysis.id,
                            source_finding_id=source_finding_id,
                            observation_type="AUDIO_ACOUSTIC_EVENT",
                            source_model=a_model,
                            source_model_revision=a_rev,
                            model_provenance=a_prov,
                            input_evidence_sha256=input_sha256,
                            integrity_status=integrity_status,
                            start_offset_sec=start_s,
                            end_offset_sec=end_s,
                            duration_sec=round(end_s - start_s, 6),
                            audio_duration_sec=audio_duration_sec,
                            absolute_start_timestamp=abs_s,
                            absolute_end_timestamp=abs_e,
                            timestamp_source=ts_src,
                            timestamp_reliability=ts_rel,
                            timestamp_precision="legacy_event",
                            event_label=label,
                            model_score=score,
                            classification_threshold=float(default_thr) if default_thr is not None else None,
                            source_segment_id=seg_id,
                            verification_status="LEGACY_UNVERIFIED",
                            analysis_status=an_status,  # type: ignore[arg-type]
                            limitations=lims,
                            metadata={"legacy_index": idx},
                        )
                    )
        else:
            missing_modalities.append("ast")

        # Deduplicate colliding observation IDs within the same analysis projection
        deduped_obs: List[AudioForensicObservation] = []
        seen_obs_ids = set()
        for obs in observations:
            if obs.observation_id in seen_obs_ids:
                excluded_items.append(
                    {
                        "modality": obs.observation_type,
                        "source_segment_id": obs.source_segment_id,
                        "reason": "DUPLICATE_OBSERVATION_ID",
                    }
                )
                continue
            seen_obs_ids.add(obs.observation_id)
            deduped_obs.append(obs)
        observations = deduped_obs

        corr_refs = cls._project_correlations(analysis, correlations or [])
        return AudioObservationBundle(
            case_id=analysis.case_id,
            evidence_id=evidence.id,
            analysis_id=analysis.id,
            analysis_status=an_status,
            source_finding_id=source_finding_id,
            input_evidence_sha256=input_sha256,
            integrity_status=integrity_status,
            selection_policy=selection_policy,
            legacy_provenance=legacy_provenance,
            is_complete=(an_status == "COMPLETED" and not missing_modalities),
            observations=observations,
            correlation_references=corr_refs,
            missing_modalities=missing_modalities,
            excluded_items=excluded_items,
            warnings=warnings,
        )

    @staticmethod
    def _project_correlations(
        analysis: AudioAnalysis,
        correlations: List[AudioCorrelation],
    ) -> List[AudioCorrelationReference]:
        refs: List[AudioCorrelationReference] = []
        for corr in correlations:
            if (
                str(corr.case_id) != str(analysis.case_id)
                or str(corr.analysis_id) != str(analysis.id)
                or str(corr.source_evidence_id) != str(analysis.evidence_id)
            ):
                continue
            conf = float(corr.confidence or 0.0)
            conf = max(0.0, min(1.0, conf)) if math.isfinite(conf) else 0.0
            refs.append(
                AudioCorrelationReference(
                    correlation_id=corr.id,
                    case_id=corr.case_id,
                    analysis_id=corr.analysis_id,
                    source_evidence_id=corr.source_evidence_id,
                    target_evidence_id=corr.target_evidence_id,
                    correlation_method=str(corr.correlation_method or "UNKNOWN"),
                    verification_status=str(corr.verification_status or "PENDING_REVIEW"),
                    confidence=conf,
                    summary=str(corr.summary or "")[:2000],
                    relevant_timestamps=list(corr.relevant_timestamps or []),
                )
            )
        return refs

    @classmethod
    async def load_and_project_analysis(
        cls,
        db: AsyncSession,
        *,
        case_id: str,
        evidence_id: str,
        user: User,
        analysis_id: Optional[str] = None,
        include_exclusive_diarization: bool = False,
    ) -> AudioObservationBundle:
        """
        Authorized, strictly read-only loader for projecting a persisted AudioAnalysis.

        Selection policy when `analysis_id` is omitted:
        - Prefer the latest `COMPLETED` analysis (ordered by created_at DESC, id DESC).
        - Only fall back to the latest `PARTIAL` or `FAILED` analysis if no `COMPLETED`
          analysis exists, recording the exact selection policy used.
        """
        await AuthorizationService.get_authorized_case(db=db, case_id=case_id, user=user)
        evidence = await AuthorizationService.get_authorized_evidence(
            db=db, evidence_id=evidence_id, user=user
        )
        validate_audio_evidence_access(evidence, case_id=case_id)

        if analysis_id is not None:
            res = await db.execute(
                select(AudioAnalysis).filter(AudioAnalysis.id == analysis_id)
            )
            analysis = res.scalars().first()
            if analysis is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Audio analysis '{analysis_id}' not found.",
                )
            if str(analysis.case_id) != str(case_id) or str(analysis.evidence_id) != str(evidence_id):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Audio analysis does not belong to the requested case/evidence.",
                )
            selection_policy = "EXPLICIT_ANALYSIS_ID"
        else:
            res = await db.execute(
                select(AudioAnalysis)
                .filter(
                    AudioAnalysis.case_id == case_id,
                    AudioAnalysis.evidence_id == evidence_id,
                )
                .order_by(AudioAnalysis.created_at.desc(), AudioAnalysis.id.desc())
            )
            all_analyses = list(res.scalars().all())
            if not all_analyses:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"No audio analyses found for evidence '{evidence_id}'.",
                )
            completed = [a for a in all_analyses if str(a.status or "").upper() == "COMPLETED"]
            if completed:
                analysis = completed[0]
                selection_policy = "LATEST_COMPLETED"
            else:
                analysis = all_analyses[0]
                selection_policy = "LATEST_NON_COMPLETED_FALLBACK"

        # Locate matching AUDIO_ANALYSIS finding (read-only)
        find_res = await db.execute(
            select(Finding).filter(
                Finding.case_id == case_id,
                Finding.evidence_id == evidence_id,
                Finding.finding_type == "AUDIO_ANALYSIS",
            )
        )
        source_finding_id: Optional[str] = None
        for f in find_res.scalars().all():
            if isinstance(f.content, dict) and f.content.get("analysis_id") == analysis.id:
                source_finding_id = f.id
                break

        # Load analysis-scoped correlations (read-only)
        corr_res = await db.execute(
            select(AudioCorrelation).filter(
                AudioCorrelation.case_id == case_id,
                AudioCorrelation.analysis_id == analysis.id,
            )
        )
        correlations = list(corr_res.scalars().all())

        return cls.project_analysis(
            analysis=analysis,
            evidence=evidence,
            source_finding_id=source_finding_id,
            correlations=correlations,
            include_exclusive_diarization=include_exclusive_diarization,
            selection_policy=selection_policy,
        )
