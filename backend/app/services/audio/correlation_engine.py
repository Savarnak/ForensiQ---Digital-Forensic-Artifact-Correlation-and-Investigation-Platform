"""
M8C.7D — Deterministic Cross-Modal Evidence Correlation Engine.

Produces explainable, provenance-preserving, unverified candidate correlations
between persisted audio observations/mentions/timelines and existing case
entities/artifacts WITHOUT inventing identities, timestamps, causal claims,
or numerical confidence probabilities.

Complexity:
- Uses indexed dictionary lookup by `(entity_type, normalized_value)` so
  cross-modal identifier matching runs in O(M + N) time (no unrestricted
  all-pairs scanning).
- Within-recording temporal overlaps are scoped strictly to the same
  `(evidence_id, audio_analysis_id)`.
- Zero DB writes, zero ML model calls, zero external LLM calls, zero I/O.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple

from pydantic import BaseModel, ConfigDict, Field

from app.services.audio.observation_schema import AudioObservationBundle

AUDIO_CORRELATION_SCHEMA_VERSION = "audio_candidate_correlation.v1"

AudioCorrelationType = Literal[
    "EXACT_IDENTIFIER_MATCH",
    "NORMALIZED_IDENTIFIER_MATCH",
    "HEURISTIC_CONTEXTUAL_ASSOCIATION",
    "WITHIN_RECORDING_TEMPORAL_OVERLAP",
    "ABSOLUTE_TEMPORAL_OVERLAP",
    "PERSISTED_AUDIO_CORRELATION",
]

CorrelationVerificationStatus = Literal[
    "UNVERIFIED_CANDIDATE",
    "LEGACY_UNVERIFIED",
]

_MIN_PHONE_DIGITS = 10
_STRUCTURED_TYPES = frozenset(
    {"EMAIL", "PHONE_CANDIDATE", "URL", "DOMAIN", "IP_ADDRESS", "ACCOUNT_HANDLE", "FILE_PATH"}
)
_HEURISTIC_TYPES = frozenset({"PERSON_MENTION", "LOCATION_MENTION", "ORGANIZATION_MENTION"})


def _deterministic_correlation_id(
    *,
    case_id: str,
    correlation_type: str,
    source_evidence_id: str,
    source_audio_analysis_id: str,
    source_observation_id: str,
    source_entity_mention_id: str,
    target_evidence_id: str,
    target_ref: str,
    normalized_value: str,
) -> str:
    canonical = "|".join(
        [
            case_id,
            correlation_type,
            source_evidence_id,
            source_audio_analysis_id,
            source_observation_id,
            source_entity_mention_id,
            target_evidence_id,
            target_ref,
            normalized_value,
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20].upper()
    return f"ACOR-{digest}"


def _parse_tz_aware_utc(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    raw = str(ts).strip()
    if not raw:
        return None
    norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(timezone.utc)


def _normalize_identifier(entity_type: str, raw_value: str) -> Optional[str]:
    """Type-compatible deterministic identifier normalization (strict, never guesses)."""
    val = str(raw_value or "").strip()
    if not val:
        return None
    if entity_type in ("EMAIL", "DOMAIN", "ACCOUNT_HANDLE", "URL"):
        return val.lower()
    if entity_type == "IP_ADDRESS":
        parts = val.split(".")
        if len(parts) != 4:
            return None
        try:
            nums = [int(p) for p in parts]
        except ValueError:
            return None
        if any(n < 0 or n > 255 for n in nums):
            return None
        return ".".join(str(n) for n in nums)
    if entity_type == "PHONE_CANDIDATE":
        digits = re.sub(r"\D", "", val)
        if len(digits) < _MIN_PHONE_DIGITS or len(digits) > 15:
            return None  # Reject incomplete or invalid-length phone candidates; never guess country code
        if len(set(digits)) == 1:
            return None  # Reject dummy repeated-digit numbers
        return digits
    if entity_type == "FILE_PATH":
        # Require at least one path separator so bare file names are NOT equated
        if "/" not in val and "\\" not in val:
            return None
        return val.replace("\\", "/").lower()
    if entity_type in _HEURISTIC_TYPES:
        return " ".join(val.lower().split())
    return None


def _map_kg_node_type(node_type: str) -> Optional[str]:
    t = str(node_type or "").upper()
    mapping = {
        "EMAIL": "EMAIL",
        "EMAIL_ADDRESS": "EMAIL",
        "PHONE": "PHONE_CANDIDATE",
        "PHONE_NUMBER": "PHONE_CANDIDATE",
        "URL": "URL",
        "DOMAIN": "DOMAIN",
        "IP": "IP_ADDRESS",
        "IP_ADDRESS": "IP_ADDRESS",
        "HANDLE": "ACCOUNT_HANDLE",
        "ACCOUNT": "ACCOUNT_HANDLE",
        "ACCOUNT_HANDLE": "ACCOUNT_HANDLE",
        "FILE_PATH": "FILE_PATH",
        "PATH": "FILE_PATH",
        "PERSON": "PERSON_MENTION",
        "USER": "PERSON_MENTION",
        "LOCATION": "LOCATION_MENTION",
        "ORGANIZATION": "ORGANIZATION_MENTION",
        "ORG": "ORGANIZATION_MENTION",
    }
    return mapping.get(t)


class _StrictCorrModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AudioCandidateCorrelation(_StrictCorrModel):
    schema_version: Literal["audio_candidate_correlation.v1"] = AUDIO_CORRELATION_SCHEMA_VERSION
    correlation_id: str
    case_id: str

    source_evidence_id: str
    target_evidence_id: Optional[str] = None
    source_observation_id: Optional[str] = None
    target_observation_id: Optional[str] = None
    source_audio_analysis_id: str
    source_entity_mention_id: Optional[str] = None
    target_entity_or_artifact_ref: Optional[str] = None
    source_finding_references: List[str] = Field(default_factory=list)

    correlation_type: AudioCorrelationType
    source_raw_value: Optional[str] = None
    target_raw_value: Optional[str] = None
    normalized_matching_value: Optional[str] = None
    matching_method: str
    supporting_provenance: Dict[str, Any] = Field(default_factory=dict)

    source_model: Optional[str] = None
    source_model_revision: Optional[str] = None
    source_evidence_sha256: Optional[str] = None
    target_evidence_sha256: Optional[str] = None

    temporal_relationship: Optional[str] = None
    is_duplicate_content: bool = False
    verification_status: CorrelationVerificationStatus = "UNVERIFIED_CANDIDATE"
    review_status: str = "PENDING_REVIEW"
    confidence: None = None
    limitations: List[str] = Field(default_factory=list)


class EvidenceSupportSummary(_StrictCorrModel):
    observation_count: int = 0
    evidence_record_count: int = 0
    unique_evidence_content_count: int = 0
    unknown_hash_evidence_count: int = 0


class AudioCorrelationProjectionResult(_StrictCorrModel):
    schema_version: Literal["audio_candidate_correlation.v1"] = AUDIO_CORRELATION_SCHEMA_VERSION
    case_id: str
    candidate_correlations: List[AudioCandidateCorrelation] = Field(default_factory=list)
    support_summary: EvidenceSupportSummary = Field(default_factory=EvidenceSupportSummary)
    excluded_items: List[Dict[str, Any]] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def correlate_audio_with_case_artifacts(
    *,
    case_id: str,
    bundles: Sequence[AudioObservationBundle],
    audio_entity_mentions: Optional[Sequence[Dict[str, Any]]] = None,
    audio_absolute_timeline_events: Optional[Sequence[Dict[str, Any]]] = None,
    existing_entities: Optional[Sequence[Dict[str, Any]]] = None,
    existing_timeline_events: Optional[Sequence[Dict[str, Any]]] = None,
    evidence_items: Optional[Sequence[Dict[str, Any]]] = None,
) -> AudioCorrelationProjectionResult:
    """
    Deterministically computes unverified candidate correlations across:
    1. Audio entity mentions vs existing case entities (O(M + N) indexed lookup).
    2. Within-recording relative interval overlaps (chunk↔speaker, chunk↔AST, speaker↔speaker).
    3. Server-trusted absolute audio events vs timezone-aware case timeline events.
    4. Existing persisted `AudioCorrelationReference` records (deduplicated & preserved).
    """
    ev_by_id: Dict[str, Dict[str, Any]] = {}
    for ev in (evidence_items or []):
        if isinstance(ev, dict) and ev.get("id"):
            ev_by_id[str(ev["id"])] = ev

    valid_bundles: List[AudioObservationBundle] = []
    excluded: List[Dict[str, Any]] = []
    warnings: List[str] = []
    seen_corr_ids: Set[str] = set()
    persisted_dedup_keys: Set[Tuple[str, str, str]] = set()
    candidates: List[AudioCandidateCorrelation] = []

    obs_ids_seen: Set[str] = set()
    ev_ids_seen: Set[str] = set()
    sha_seen: Set[str] = set()

    for b in bundles:
        if str(b.case_id) != str(case_id):
            excluded.append({"analysis_id": b.analysis_id, "reason": "CROSS_CASE_BUNDLE"})
            warnings.append(f"Skipped cross-case audio bundle '{b.analysis_id}'.")
            continue
        if b.analysis_status not in ("COMPLETED", "PARTIAL"):
            excluded.append({"analysis_id": b.analysis_id, "reason": f"ANALYSIS_STATUS_{b.analysis_status}"})
            continue
        valid_bundles.append(b)
        ev_ids_seen.add(b.evidence_id)
        if b.input_evidence_sha256:
            sha_seen.add(b.input_evidence_sha256.upper())
        for o in b.observations:
            obs_ids_seen.add(o.observation_id)

    def _emit(c: AudioCandidateCorrelation) -> None:
        if c.correlation_id in seen_corr_ids:
            return
        seen_corr_ids.add(c.correlation_id)
        candidates.append(c)
        ev_ids_seen.add(c.source_evidence_id)
        if c.source_evidence_sha256:
            sha_seen.add(c.source_evidence_sha256.upper())
        if c.target_evidence_id:
            ev_ids_seen.add(c.target_evidence_id)
        if c.target_evidence_sha256:
            sha_seen.add(c.target_evidence_sha256.upper())

    # ------------------------------------------------------------------
    # 1. Indexed identifier lookup: existing case entities by (type, norm_val)
    # ------------------------------------------------------------------
    entity_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for node in (existing_entities or []):
        if not isinstance(node, dict):
            continue
        mapped_type = _map_kg_node_type(node.get("entity_type") or node.get("type") or "")
        if not mapped_type:
            continue
        raw_val = node.get("identifier") or node.get("value") or node.get("name") or ""
        norm_val = _normalize_identifier(mapped_type, str(raw_val))
        if not norm_val:
            continue
        entity_index.setdefault((mapped_type, norm_val), []).append(node)

    active_bundle_map = {(b.evidence_id, b.analysis_id): b for b in valid_bundles}

    for m in (audio_entity_mentions or []):
        if not isinstance(m, dict):
            continue
        if str(m.get("case_id") or "") != str(case_id):
            continue
        key_ba = (str(m.get("evidence_id") or ""), str(m.get("audio_analysis_id") or ""))
        bundle = active_bundle_map.get(key_ba)
        if bundle is None:
            continue
        m_type = str(m.get("entity_type") or "")
        raw_m_val = str(m.get("raw_text") or "")
        norm_m_val = _normalize_identifier(m_type, raw_m_val)
        if not norm_m_val:
            continue

        matches = entity_index.get((m_type, norm_m_val), [])
        for target_node in matches:
            tgt_raw = str(target_node.get("identifier") or target_node.get("value") or target_node.get("name") or "")
            tgt_ref = str(target_node.get("id") or target_node.get("entity_id") or tgt_raw)
            tgt_ev_id = str(target_node.get("evidence_id") or target_node.get("source_evidence_id") or "") or None
            tgt_sha = (ev_by_id.get(tgt_ev_id, {}).get("hash_sha256") or None) if tgt_ev_id else None
            src_sha = bundle.input_evidence_sha256
            dup_content = bool(src_sha and tgt_sha and src_sha.upper() == str(tgt_sha).upper())

            if m_type in _HEURISTIC_TYPES:
                corr_type: AudioCorrelationType = "HEURISTIC_CONTEXTUAL_ASSOCIATION"
                method = "heuristic_case_insensitive_match"
            elif raw_m_val == tgt_raw:
                corr_type = "EXACT_IDENTIFIER_MATCH"
                method = "exact_typed_identifier_match"
            else:
                corr_type = "NORMALIZED_IDENTIFIER_MATCH"
                method = "normalized_typed_identifier_match"

            lims = [
                "Candidate correlation only; does not establish identical real-world identity or causation.",
                "Requires investigator review (PENDING_REVIEW).",
            ]
            if m_type == "IP_ADDRESS":
                lims.append("Shared IP address does not establish personal identity.")
            if m_type == "FILE_PATH":
                lims.append("Matching path string does not prove identical file contents without hash verification.")
            if dup_content:
                lims.append("Source and target share identical SHA-256 content; not independent corroboration.")

            cid = _deterministic_correlation_id(
                case_id=case_id,
                correlation_type=corr_type,
                source_evidence_id=bundle.evidence_id,
                source_audio_analysis_id=bundle.analysis_id,
                source_observation_id=str(m.get("source_observation_id") or ""),
                source_entity_mention_id=str(m.get("mention_id") or ""),
                target_evidence_id=tgt_ev_id or "",
                target_ref=tgt_ref,
                normalized_value=norm_m_val,
            )
            _emit(
                AudioCandidateCorrelation(
                    correlation_id=cid,
                    case_id=case_id,
                    source_evidence_id=bundle.evidence_id,
                    target_evidence_id=tgt_ev_id,
                    source_observation_id=m.get("source_observation_id"),
                    source_audio_analysis_id=bundle.analysis_id,
                    source_entity_mention_id=m.get("mention_id"),
                    target_entity_or_artifact_ref=tgt_ref,
                    source_finding_references=[bundle.source_finding_id] if bundle.source_finding_id else [],
                    correlation_type=corr_type,
                    source_raw_value=raw_m_val,
                    target_raw_value=tgt_raw,
                    normalized_matching_value=norm_m_val,
                    matching_method=method,
                    supporting_provenance={
                        "speaker_association_status": m.get("speaker_association_status"),
                        "is_speaker_ambiguous": m.get("is_speaker_ambiguous"),
                    },
                    source_model=m.get("source_model"),
                    source_model_revision=m.get("source_model_revision"),
                    source_evidence_sha256=src_sha,
                    target_evidence_sha256=str(tgt_sha).upper() if tgt_sha else None,
                    is_duplicate_content=dup_content,
                    verification_status="LEGACY_UNVERIFIED" if bundle.legacy_provenance else "UNVERIFIED_CANDIDATE",
                    review_status="PENDING_REVIEW",
                    limitations=lims,
                )
            )
            persisted_dedup_keys.add((bundle.evidence_id, tgt_ev_id or "", norm_m_val))

    # ------------------------------------------------------------------
    # 2. Within-recording relative temporal overlaps (same evidence & analysis ONLY)
    # ------------------------------------------------------------------
    for b in valid_bundles:
        chunks = [o for o in b.observations if o.observation_type == "AUDIO_TRANSCRIPT_CHUNK"]
        regular_diar = [
            o for o in b.observations
            if o.observation_type == "AUDIO_SPEAKER_SEGMENT"
            and o.segment_representation == "REGULAR"
            and o.counts_as_independent_evidence
        ]
        ast_evs = [o for o in b.observations if o.observation_type == "AUDIO_ACOUSTIC_EVENT"]

        # Chunk ↔ AST acoustic event overlap
        for ch in chunks:
            for ae in ast_evs:
                if min(ch.end_offset_sec, ae.end_offset_sec) > max(ch.start_offset_sec, ae.start_offset_sec):
                    cid = _deterministic_correlation_id(
                        case_id=case_id,
                        correlation_type="WITHIN_RECORDING_TEMPORAL_OVERLAP",
                        source_evidence_id=b.evidence_id,
                        source_audio_analysis_id=b.analysis_id,
                        source_observation_id=ch.observation_id,
                        source_entity_mention_id="",
                        target_evidence_id=b.evidence_id,
                        target_ref=ae.observation_id,
                        normalized_value="chunk_ast_overlap",
                    )
                    _emit(
                        AudioCandidateCorrelation(
                            correlation_id=cid,
                            case_id=case_id,
                            source_evidence_id=b.evidence_id,
                            target_evidence_id=b.evidence_id,
                            source_observation_id=ch.observation_id,
                            target_observation_id=ae.observation_id,
                            source_audio_analysis_id=b.analysis_id,
                            target_entity_or_artifact_ref=ae.observation_id,
                            source_finding_references=[b.source_finding_id] if b.source_finding_id else [],
                            correlation_type="WITHIN_RECORDING_TEMPORAL_OVERLAP",
                            source_raw_value="transcript_chunk",
                            target_raw_value=ae.event_label,
                            normalized_matching_value=ae.event_label,
                            matching_method="within_recording_interval_overlap",
                            source_model=ch.source_model,
                            source_model_revision=ch.source_model_revision,
                            source_evidence_sha256=b.input_evidence_sha256,
                            target_evidence_sha256=b.input_evidence_sha256,
                            temporal_relationship="INTERVAL_OVERLAP",
                            is_duplicate_content=True,
                            verification_status="LEGACY_UNVERIFIED" if b.legacy_provenance else "UNVERIFIED_CANDIDATE",
                            review_status="PENDING_REVIEW",
                            limitations=[
                                "Derived from the same recording; NOT independent evidence.",
                                "Temporal overlap does not prove the acoustic pattern was caused by the speaker.",
                            ],
                        )
                    )

        # Overlapping simultaneous regular speaker segments within the same recording
        for i, s1 in enumerate(regular_diar):
            for s2 in regular_diar[i + 1:]:
                if s1.speaker_label == s2.speaker_label:
                    continue
                if min(s1.end_offset_sec, s2.end_offset_sec) > max(s1.start_offset_sec, s2.start_offset_sec):
                    cid = _deterministic_correlation_id(
                        case_id=case_id,
                        correlation_type="WITHIN_RECORDING_TEMPORAL_OVERLAP",
                        source_evidence_id=b.evidence_id,
                        source_audio_analysis_id=b.analysis_id,
                        source_observation_id=s1.observation_id,
                        source_entity_mention_id="",
                        target_evidence_id=b.evidence_id,
                        target_ref=s2.observation_id,
                        normalized_value="speaker_overlap",
                    )
                    _emit(
                        AudioCandidateCorrelation(
                            correlation_id=cid,
                            case_id=case_id,
                            source_evidence_id=b.evidence_id,
                            target_evidence_id=b.evidence_id,
                            source_observation_id=s1.observation_id,
                            target_observation_id=s2.observation_id,
                            source_audio_analysis_id=b.analysis_id,
                            target_entity_or_artifact_ref=s2.observation_id,
                            source_finding_references=[b.source_finding_id] if b.source_finding_id else [],
                            correlation_type="WITHIN_RECORDING_TEMPORAL_OVERLAP",
                            source_raw_value=s1.speaker_label,
                            target_raw_value=s2.speaker_label,
                            normalized_matching_value="simultaneous_speech_overlap",
                            matching_method="within_recording_interval_overlap",
                            source_model=s1.source_model,
                            source_model_revision=s1.source_model_revision,
                            source_evidence_sha256=b.input_evidence_sha256,
                            target_evidence_sha256=b.input_evidence_sha256,
                            temporal_relationship="INTERVAL_OVERLAP",
                            is_duplicate_content=True,
                            verification_status="LEGACY_UNVERIFIED" if b.legacy_provenance else "UNVERIFIED_CANDIDATE",
                            review_status="PENDING_REVIEW",
                            limitations=[
                                "Anonymous speaker labels are scoped to this recording/analysis only.",
                                "Derived from the same recording; NOT independent evidence.",
                            ],
                        )
                    )

    # ------------------------------------------------------------------
    # 3. Trusted absolute cross-artifact temporal overlap ONLY
    # ------------------------------------------------------------------
    for a_ev in (audio_absolute_timeline_events or []):
        if not isinstance(a_ev, dict):
            continue
        if a_ev.get("timestamp_status") != "TRUSTED_ABSOLUTE_DERIVED":
            continue
        if str(a_ev.get("case_id") or "") != str(case_id):
            continue
        a_start = _parse_tz_aware_utc(a_ev.get("absolute_start_timestamp"))
        a_end = _parse_tz_aware_utc(a_ev.get("absolute_end_timestamp")) or a_start
        if a_start is None or a_end is None:
            continue
        for t_ev in (existing_timeline_events or []):
            if not isinstance(t_ev, dict):
                continue
            t_dt = _parse_tz_aware_utc(t_ev.get("event_timestamp") or t_ev.get("timestamp"))
            if t_dt is None:
                continue  # Never compare naive/unknown local time against UTC
            if a_start <= t_dt <= a_end:
                t_ref = str(t_ev.get("event_id") or t_ev.get("id") or "timeline_event")
                t_ev_id = str(t_ev.get("source_evidence_id") or t_ev.get("evidence_id") or "") or None
                cid = _deterministic_correlation_id(
                    case_id=case_id,
                    correlation_type="ABSOLUTE_TEMPORAL_OVERLAP",
                    source_evidence_id=str(a_ev.get("evidence_id") or ""),
                    source_audio_analysis_id=str(a_ev.get("audio_analysis_id") or ""),
                    source_observation_id=str(a_ev.get("source_observation_id") or ""),
                    source_entity_mention_id="",
                    target_evidence_id=t_ev_id or "",
                    target_ref=t_ref,
                    normalized_value="absolute_interval_overlap",
                )
                _emit(
                    AudioCandidateCorrelation(
                        correlation_id=cid,
                        case_id=case_id,
                        source_evidence_id=str(a_ev.get("evidence_id") or ""),
                        target_evidence_id=t_ev_id,
                        source_observation_id=a_ev.get("source_observation_id"),
                        source_audio_analysis_id=str(a_ev.get("audio_analysis_id") or ""),
                        target_entity_or_artifact_ref=t_ref,
                        source_finding_references=[a_ev["source_finding_id"]] if a_ev.get("source_finding_id") else [],
                        correlation_type="ABSOLUTE_TEMPORAL_OVERLAP",
                        source_raw_value=a_ev.get("absolute_start_timestamp"),
                        target_raw_value=t_ev.get("event_timestamp") or t_ev.get("timestamp"),
                        normalized_matching_value=a_ev.get("absolute_start_timestamp"),
                        matching_method="trusted_utc_interval_overlap",
                        source_model=a_ev.get("source_model"),
                        source_model_revision=a_ev.get("source_model_revision"),
                        source_evidence_sha256=a_ev.get("input_evidence_sha256"),
                        temporal_relationship="ABSOLUTE_OVERLAP",
                        verification_status="UNVERIFIED_CANDIDATE",
                        review_status="PENDING_REVIEW",
                        limitations=[
                            "Temporal overlap indicates co-occurrence only, not causation.",
                        ],
                    )
                )

    # ------------------------------------------------------------------
    # 4. Existing persisted AudioCorrelationReference records
    # ------------------------------------------------------------------
    for b in valid_bundles:
        for ref in b.correlation_references:
            if str(ref.case_id) != str(case_id) or str(ref.source_evidence_id) != str(b.evidence_id):
                excluded.append({"correlation_id": ref.correlation_id, "reason": "CROSS_CASE_OR_SOURCE_MISMATCH"})
                continue
            if ref.target_evidence_id and ev_by_id and ref.target_evidence_id not in ev_by_id:
                excluded.append({"correlation_id": ref.correlation_id, "reason": "TARGET_EVIDENCE_NOT_IN_CASE"})
                continue
            tgt_sha_raw = (
                ev_by_id.get(ref.target_evidence_id, {}).get("hash_sha256")
                if ref.target_evidence_id
                else None
            )
            _emit(
                AudioCandidateCorrelation(
                    correlation_id=ref.correlation_id,
                    case_id=ref.case_id,
                    source_evidence_id=ref.source_evidence_id,
                    target_evidence_id=ref.target_evidence_id,
                    source_audio_analysis_id=ref.analysis_id,
                    source_finding_references=[b.source_finding_id] if b.source_finding_id else [],
                    correlation_type="PERSISTED_AUDIO_CORRELATION",
                    matching_method=ref.correlation_method,
                    supporting_provenance={"summary": ref.summary, "relevant_timestamps": ref.relevant_timestamps},
                    source_evidence_sha256=b.input_evidence_sha256,
                    target_evidence_sha256=str(tgt_sha_raw).upper() if tgt_sha_raw else None,
                    is_duplicate_content=bool(
                        b.input_evidence_sha256
                        and tgt_sha_raw
                        and b.input_evidence_sha256.upper() == str(tgt_sha_raw).upper()
                    ),
                    verification_status="LEGACY_UNVERIFIED",
                    review_status=ref.verification_status,
                    limitations=[
                        "Projected from existing persisted AudioCorrelation record; not promoted to verified relationship.",
                    ],
                )
            )

    unknown_hash_ev_ids: Set[str] = set()
    for ev_id in ev_ids_seen:
        ev_sha = ev_by_id.get(ev_id, {}).get("hash_sha256")
        if not ev_sha and not any(
            (b.evidence_id == ev_id and b.input_evidence_sha256) for b in valid_bundles
        ):
            unknown_hash_ev_ids.add(ev_id)

    return AudioCorrelationProjectionResult(
        case_id=case_id,
        candidate_correlations=candidates,
        support_summary=EvidenceSupportSummary(
            observation_count=len(obs_ids_seen),
            evidence_record_count=len(ev_ids_seen),
            unique_evidence_content_count=len(sha_seen),
            unknown_hash_evidence_count=len(unknown_hash_ev_ids),
        ),
        excluded_items=excluded,
        warnings=warnings,
    )
