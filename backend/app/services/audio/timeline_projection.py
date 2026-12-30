"""
M8C.7C — Deterministic Audio Forensic Timeline Projection Service.

Projects normalized `AudioObservationBundle` records into two semantically
distinct, transient timeline representations:
1. `absolute_events`: ONLY for observations backed by an explicit, server-trusted
   `AudioRecordingTimeAnchor` supplied out-of-band via `trusted_recording_anchors`.
   Metadata-only claims (even with `verified=True` and an allowed source string)
   are NEVER promoted to the absolute case timeline; they are retained as
   `unverified_anchor_candidate` inside recording-relative timelines.
2. `relative_timelines`: Recording-relative timelines grouped strictly by
   `(evidence_id, audio_analysis_id)` and sorted by `(start_offset_sec, end_offset_sec, event_id)`.
   No chronological ordering is implied across separate unanchored recordings.

Guarantees:
- Zero DB writes, zero ML model calls, zero external LLM calls, zero file/network I/O.
- Reuses `AudioForensicObservation.observation_id` as deterministic `event_id`.
- Uses `REGULAR` diarization ONLY (`EXCLUSIVE` diarization excluded from independent events).
- Attaches `AudioEntityMention` IDs to their source transcript chunk without creating
  independent timeline events for mentions.
- Never merges adjacent AST windows or fabricates word-level timestamps.
"""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.services.audio.observation_schema import (
    AudioForensicObservation,
    AudioObservationBundle,
    AudioObservationType,
    AudioRecordingTimeAnchor,
    ObservationIntegrityStatus,
    ObservationVerificationStatus,
)

AUDIO_TIMELINE_SCHEMA_VERSION = "audio_timeline.v1"

AudioTimelineTimestampStatus = Literal[
    "TRUSTED_ABSOLUTE_DERIVED",
    "UNVERIFIED_ANCHOR_CANDIDATE",
    "UNKNOWN_ABSOLUTE",
]


class _StrictTimelineModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AudioTimelineEvent(_StrictTimelineModel):
    schema_version: Literal["audio_timeline.v1"] = AUDIO_TIMELINE_SCHEMA_VERSION
    event_id: str  # Deterministic == source observation_id
    source_observation_id: str
    case_id: str
    evidence_id: str
    audio_analysis_id: str
    source_finding_id: Optional[str] = None

    event_type: AudioObservationType
    source_model: Optional[str] = None
    source_model_revision: Optional[str] = None
    input_evidence_sha256: Optional[str] = None
    integrity_status: ObservationIntegrityStatus
    verification_status: ObservationVerificationStatus
    analysis_status: str

    # Relative audio timing (always preserved)
    start_offset_sec: float = Field(ge=0.0)
    end_offset_sec: float = Field(ge=0.0)
    duration_sec: float = Field(ge=0.0)
    timestamp_precision: str

    # Absolute timing (populated ONLY when backed by server-trusted anchor)
    absolute_start_timestamp: Optional[str] = None
    absolute_end_timestamp: Optional[str] = None
    timestamp_source: str
    timestamp_status: AudioTimelineTimestampStatus
    unverified_anchor_candidate: Optional[str] = None

    # Modality content
    transcript_text: Optional[str] = None
    detected_language: Optional[str] = None
    speaker_label: Optional[str] = None
    scoped_speaker_id: Optional[str] = None
    segment_representation: Optional[str] = None
    is_overlap: bool = False
    event_label: Optional[str] = None
    model_score: Optional[float] = None
    score_is_calibrated_confidence: Literal[False] = False
    classification_threshold: Optional[float] = None

    # Attached entity mention references (never promoted to standalone timeline events)
    entity_mention_ids: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class RecordingRelativeTimeline(_StrictTimelineModel):
    case_id: str
    evidence_id: str
    audio_analysis_id: str
    timeline_scope: Literal["RECORDING_RELATIVE_ONLY"] = "RECORDING_RELATIVE_ONLY"
    ordering_disclaimer: str = (
        "Offsets are relative to the start of this specific recording/analysis only. "
        "No chronological ordering is implied relative to other recordings or case events."
    )
    events: List[AudioTimelineEvent] = Field(default_factory=list)


class AudioTimelineProjectionResult(_StrictTimelineModel):
    schema_version: Literal["audio_timeline.v1"] = AUDIO_TIMELINE_SCHEMA_VERSION
    case_id: str
    absolute_events: List[AudioTimelineEvent] = Field(default_factory=list)
    relative_timelines: List[RecordingRelativeTimeline] = Field(default_factory=list)
    excluded_observations: List[Dict[str, Any]] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _lookup_trusted_anchor(
    anchors: Optional[Dict[str, AudioRecordingTimeAnchor]],
    evidence_id: str,
    analysis_id: str,
) -> Optional[AudioRecordingTimeAnchor]:
    if not anchors:
        return None
    candidate = anchors.get(f"{evidence_id}:{analysis_id}") or anchors.get(evidence_id)
    if candidate is None or not candidate.verified:
        return None
    return candidate


def _group_mention_ids_by_obs(
    audio_entity_mentions: Optional[Sequence[Dict[str, Any]]],
    case_id: str,
) -> Dict[str, List[str]]:
    by_obs: Dict[str, List[str]] = {}
    if not audio_entity_mentions:
        return by_obs
    for m in audio_entity_mentions:
        if not isinstance(m, dict):
            continue
        if str(m.get("case_id") or "") != str(case_id):
            continue
        obs_id = m.get("source_observation_id")
        mid = m.get("mention_id")
        if obs_id and mid:
            lst = by_obs.setdefault(str(obs_id), [])
            if str(mid) not in lst:
                lst.append(str(mid))
    for k in by_obs:
        by_obs[k].sort()
    return by_obs


def _build_timeline_event(
    obs: AudioForensicObservation,
    *,
    trusted_anchor: Optional[AudioRecordingTimeAnchor],
    mention_ids: List[str],
) -> AudioTimelineEvent:
    abs_s: Optional[str] = None
    abs_e: Optional[str] = None
    unverified_cand: Optional[str] = None
    ts_status: AudioTimelineTimestampStatus
    ts_source = obs.timestamp_source
    lims = list(obs.limitations)

    if trusted_anchor is not None:
        abs_s = trusted_anchor.compute_absolute_iso(obs.start_offset_sec)
        abs_e = trusted_anchor.compute_absolute_iso(obs.end_offset_sec)
        ts_source = trusted_anchor.source
        ts_status = "TRUSTED_ABSOLUTE_DERIVED"
        lims.append(
            f"Absolute UTC timestamps derived from server-trusted anchor '{trusted_anchor.source}' "
            f"({trusted_anchor.recording_start_utc}) plus relative offset."
        )
    elif obs.absolute_start_timestamp is not None:
        # Metadata-only claim without server-side trust verification -> NEVER enter absolute timeline!
        unverified_cand = obs.absolute_start_timestamp
        ts_status = "UNVERIFIED_ANCHOR_CANDIDATE"
        lims.append(
            "Metadata-supplied recording-start timestamp lacks server-side trust verification; "
            "retained as unverified candidate and excluded from absolute case timeline."
        )
    else:
        ts_status = "UNKNOWN_ABSOLUTE"

    scoped_spk = (
        f"{obs.evidence_id}:{obs.audio_analysis_id}:{obs.speaker_label}"
        if obs.speaker_label
        else None
    )

    return AudioTimelineEvent(
        event_id=obs.observation_id,
        source_observation_id=obs.observation_id,
        case_id=obs.case_id,
        evidence_id=obs.evidence_id,
        audio_analysis_id=obs.audio_analysis_id,
        source_finding_id=obs.source_finding_id,
        event_type=obs.observation_type,
        source_model=obs.source_model,
        source_model_revision=obs.source_model_revision,
        input_evidence_sha256=obs.input_evidence_sha256,
        integrity_status=obs.integrity_status,
        verification_status=obs.verification_status,
        analysis_status=obs.analysis_status,
        start_offset_sec=obs.start_offset_sec,
        end_offset_sec=obs.end_offset_sec,
        duration_sec=obs.duration_sec,
        timestamp_precision=obs.timestamp_precision,
        absolute_start_timestamp=abs_s,
        absolute_end_timestamp=abs_e,
        timestamp_source=ts_source,
        timestamp_status=ts_status,
        unverified_anchor_candidate=unverified_cand,
        transcript_text=obs.transcript_text,
        detected_language=obs.detected_language,
        speaker_label=obs.speaker_label,
        scoped_speaker_id=scoped_spk,
        segment_representation=obs.segment_representation,
        is_overlap=obs.is_overlap,
        event_label=obs.event_label,
        model_score=obs.model_score,
        classification_threshold=obs.classification_threshold,
        entity_mention_ids=mention_ids,
        limitations=lims,
    )


def project_audio_timelines(
    bundles: Sequence[AudioObservationBundle],
    *,
    case_id: str,
    audio_entity_mentions: Optional[Sequence[Dict[str, Any]]] = None,
    trusted_recording_anchors: Optional[Dict[str, AudioRecordingTimeAnchor]] = None,
) -> AudioTimelineProjectionResult:
    """
    Deterministically projects validated `AudioObservationBundle` records into
    separate absolute and recording-relative timelines.
    """
    mentions_by_obs = _group_mention_ids_by_obs(audio_entity_mentions, case_id)
    absolute_events: List[AudioTimelineEvent] = []
    relative_groups: Dict[tuple[str, str], List[AudioTimelineEvent]] = {}
    excluded: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen_event_ids: set[str] = set()

    for bundle in bundles:
        if str(bundle.case_id) != str(case_id):
            excluded.append({"analysis_id": bundle.analysis_id, "reason": "CROSS_CASE_BUNDLE"})
            warnings.append(f"Skipped cross-case audio bundle '{bundle.analysis_id}'.")
            continue
        if bundle.analysis_status not in ("COMPLETED", "PARTIAL"):
            excluded.append({"analysis_id": bundle.analysis_id, "reason": f"ANALYSIS_STATUS_{bundle.analysis_status}"})
            continue

        anchor = _lookup_trusted_anchor(trusted_recording_anchors, bundle.evidence_id, bundle.analysis_id)

        for obs in bundle.observations:
            # Never project EXCLUSIVE diarization as independent timeline events
            if obs.observation_type == "AUDIO_SPEAKER_SEGMENT" and (
                obs.segment_representation == "EXCLUSIVE" or not obs.counts_as_independent_evidence
            ):
                excluded.append(
                    {
                        "observation_id": obs.observation_id,
                        "reason": "EXCLUSIVE_DIARIZATION_NOT_PROJECTED",
                    }
                )
                continue
            if obs.observation_id in seen_event_ids:
                excluded.append(
                    {
                        "observation_id": obs.observation_id,
                        "reason": "DUPLICATE_EVENT_ID",
                    }
                )
                continue
            seen_event_ids.add(obs.observation_id)

            ev = _build_timeline_event(
                obs,
                trusted_anchor=anchor,
                mention_ids=mentions_by_obs.get(obs.observation_id, []),
            )
            if ev.timestamp_status == "TRUSTED_ABSOLUTE_DERIVED":
                absolute_events.append(ev)
            else:
                key = (ev.evidence_id, ev.audio_analysis_id)
                relative_groups.setdefault(key, []).append(ev)

    absolute_events.sort(
        key=lambda e: (e.absolute_start_timestamp or "", e.start_offset_sec, e.end_offset_sec, e.event_id)
    )
    relative_timelines = [
        RecordingRelativeTimeline(
            case_id=case_id,
            evidence_id=ev_id,
            audio_analysis_id=an_id,
            events=sorted(evs, key=lambda e: (e.start_offset_sec, e.end_offset_sec, e.event_id)),
        )
        for (ev_id, an_id), evs in sorted(relative_groups.items())
    ]

    return AudioTimelineProjectionResult(
        case_id=case_id,
        absolute_events=absolute_events,
        relative_timelines=relative_timelines,
        excluded_observations=excluded,
        warnings=warnings,
    )
