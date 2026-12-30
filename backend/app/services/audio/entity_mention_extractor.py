"""
M8C.7B — Provenance-preserving Audio Entity Mention Contract & Deterministic Extractor.

Extracts structured identifiers and limited heuristic mentions from normalized
`AUDIO_TRANSCRIPT_CHUNK` observations and associates them with anonymous,
recording/analysis-scoped `REGULAR` Community-1 speaker segments using validated
relative audio offsets.

Guarantees:
- Zero ML model loads, zero external LLM calls, zero DB writes, zero network/file I/O.
- Zero fabricated confidence probabilities (`confidence` is always None).
- All transcript-derived mentions remain `MACHINE_GENERATED_UNVERIFIED` or `LEGACY_UNVERIFIED`.
- Preserves English, Hindi, and Tamil Unicode verbatim (no transliteration/translation).
- Uses `REGULAR` diarization only; never counts `EXCLUSIVE` diarization as extra evidence.
- Never infers personal identity from speaker labels or mentioned names.
- Never matches `SPEAKER_00` across different recordings or analysis attempts.
"""
from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel, ConfigDict, Field

from app.services.audio.observation_schema import (
    AudioForensicObservation,
    AudioObservationBundle,
    ObservationVerificationStatus,
)

AUDIO_ENTITY_MENTION_SCHEMA_VERSION = "audio_entity_mention.v1"

AudioEntityType = Literal[
    "PERSON_MENTION",
    "LOCATION_MENTION",
    "ORGANIZATION_MENTION",
    "EMAIL",
    "PHONE_CANDIDATE",
    "URL",
    "DOMAIN",
    "IP_ADDRESS",
    "DATE_MENTION",
    "TIME_MENTION",
    "FILE_PATH",
    "ACCOUNT_HANDLE",
]
ExtractionCategory = Literal["STRUCTURED_IDENTIFIER", "HEURISTIC_MENTION"]
SpeakerAssociationMethod = Literal[
    "REGULAR_DIARIZATION_INTERVAL_OVERLAP",
    "ALIGNED_CHUNK_CANDIDATES",
    "UNKNOWN",
]
SpeakerAssociationStatus = Literal[
    "SINGLE_CANDIDATE",
    "AMBIGUOUS_MULTI_SPEAKER",
    "UNKNOWN",
]

# Reuse core structured patterns consistent with audio_entity_extractor.py & text_entity_extractor.py
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"(?<![a-zA-Z0-9@./:-])\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|edu|gov|io|co|in|uk|info|biz|local)\b(?![/@])",
    re.IGNORECASE,
)
_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_PHONE_RE = re.compile(r"\+?\d{1,4}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}")
_HANDLE_RE = re.compile(r"(?<![a-zA-Z0-9._%+-])@[a-zA-Z][a-zA-Z0-9_]{2,29}")
_DATE_RE = re.compile(
    r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}(?:,?\s+\d{4})?)\b",
    re.IGNORECASE,
)
_TIME_RE = re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?:\s?[ap]\.?m\.?)?\b", re.IGNORECASE)
_FILE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\s]+\\)*[^\\/:*?\"<>|\r\n\s]+|"
    r"(?<!:)/(?:[a-zA-Z0-9._-]+/)+[a-zA-Z0-9._-]+)"
)
_PERSON_PREFIX_RE = re.compile(
    r"\b(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b"
)
_LOCATION_HINT_RE = re.compile(
    r"\b(?:at|in|near|from|to)\s+([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,2})"
)
_ORG_HINT_RE = re.compile(
    r"\b([A-Z][a-zA-Z0-9&]+(?:\s+[A-Z][a-zA-Z0-9&]+){0,3}\s+"
    r"(?:Ltd|Inc|Corp|LLC|Bank|Police|Station|Hospital|Dept|Department|Agency|University))\b"
)

_MULTILINGUAL_LIMITATION = (
    "Local regex/heuristic extraction supports structured identifiers across scripts "
    "and limited English name/location/organization patterns; Hindi/Tamil NER is not supported locally."
)


def deterministic_mention_id(
    *,
    case_id: str,
    evidence_id: str,
    audio_analysis_id: str,
    source_observation_id: str,
    entity_type: str,
    char_start: int,
    char_end: int,
    raw_text: str,
) -> str:
    canonical = "|".join(
        [
            str(case_id).strip(),
            str(evidence_id).strip(),
            str(audio_analysis_id).strip(),
            str(source_observation_id).strip(),
            str(entity_type).strip(),
            str(char_start),
            str(char_end),
            str(raw_text),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20].upper()
    return f"AENT-{digest}"


def _scoped_speaker_id(evidence_id: str, audio_analysis_id: str, speaker_label: str) -> str:
    return f"{evidence_id}:{audio_analysis_id}:{speaker_label}"


def _union_duration(intervals: List[Tuple[float, float]]) -> float:
    if not intervals:
        return 0.0
    sorted_iv = sorted(intervals)
    cur_s, cur_e = sorted_iv[0]
    total = 0.0
    for s, e in sorted_iv[1:]:
        if s <= cur_e:
            cur_e = max(cur_e, e)
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return round(total, 6)


class _StrictMentionModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SpeakerAssociationItem(_StrictMentionModel):
    scoped_speaker_id: str
    speaker_label: str
    overlap_duration_sec: float = Field(ge=0.0)
    source_segment_id: Optional[str] = None
    representation: Literal["REGULAR"] = "REGULAR"


class AudioEntityMention(_StrictMentionModel):
    """Provenance-preserving, unverified entity mention extracted from an audio transcript chunk."""

    schema_version: Literal["audio_entity_mention.v1"] = AUDIO_ENTITY_MENTION_SCHEMA_VERSION
    mention_id: str
    case_id: str
    evidence_id: str
    audio_analysis_id: str
    source_observation_id: str
    source_finding_id: Optional[str] = None

    entity_type: AudioEntityType
    extraction_category: ExtractionCategory
    raw_text: str
    normalized_value: str
    char_start: int = Field(ge=0)
    char_end: int = Field(ge=0)

    # Chunk-level relative audio offsets (never fabricated word-level timestamps)
    start_offset_sec: float = Field(ge=0.0)
    end_offset_sec: float = Field(ge=0.0)
    timestamp_precision: str = "chunk_level_30s"
    absolute_start_timestamp: Optional[str] = None
    absolute_end_timestamp: Optional[str] = None

    # Anonymous recording/analysis-scoped speaker association
    speaker_associations: List[SpeakerAssociationItem] = Field(default_factory=list)
    speaker_association_method: SpeakerAssociationMethod = "UNKNOWN"
    speaker_association_status: SpeakerAssociationStatus = "UNKNOWN"
    is_speaker_ambiguous: bool = False

    # Provenance
    extraction_method: str
    detected_language: Optional[str] = None
    source_model: Optional[str] = None
    source_model_revision: Optional[str] = None
    input_evidence_sha256: Optional[str] = None
    verification_status: ObservationVerificationStatus = "MACHINE_GENERATED_UNVERIFIED"
    confidence: None = None
    limitations: List[str] = Field(default_factory=list)


def _associate_speakers(
    chunk: AudioForensicObservation,
    regular_diar_segments: Sequence[AudioForensicObservation],
) -> Tuple[List[SpeakerAssociationItem], SpeakerAssociationMethod, SpeakerAssociationStatus, bool]:
    """
    Associates a transcript chunk with anonymous REGULAR diarization segments
    using relative audio offset overlap. Never uses EXCLUSIVE diarization.
    """
    by_speaker: Dict[str, Tuple[List[Tuple[float, float]], Optional[str]]] = {}
    for seg in regular_diar_segments:
        if (
            seg.observation_type != "AUDIO_SPEAKER_SEGMENT"
            or seg.segment_representation != "REGULAR"
            or not seg.counts_as_independent_evidence
            or seg.case_id != chunk.case_id
            or seg.evidence_id != chunk.evidence_id
            or seg.audio_analysis_id != chunk.audio_analysis_id
            or not seg.speaker_label
        ):
            continue
        ov_s = max(chunk.start_offset_sec, seg.start_offset_sec)
        ov_e = min(chunk.end_offset_sec, seg.end_offset_sec)
        if ov_e > ov_s:
            ivs, first_id = by_speaker.get(seg.speaker_label, ([], seg.source_segment_id))
            ivs.append((round(ov_s, 6), round(ov_e, 6)))
            by_speaker[seg.speaker_label] = (ivs, first_id)

    if by_speaker:
        items = [
            SpeakerAssociationItem(
                scoped_speaker_id=_scoped_speaker_id(chunk.evidence_id, chunk.audio_analysis_id, label),
                speaker_label=label,
                overlap_duration_sec=_union_duration(ivs),
                source_segment_id=first_id,
                representation="REGULAR",
            )
            for label, (ivs, first_id) in sorted(by_speaker.items())
        ]
        if len(items) == 1:
            return items, "REGULAR_DIARIZATION_INTERVAL_OVERLAP", "SINGLE_CANDIDATE", False
        return items, "REGULAR_DIARIZATION_INTERVAL_OVERLAP", "AMBIGUOUS_MULTI_SPEAKER", True

    # Fallback to chunk-level aligned candidates already stored on the observation
    if chunk.candidate_speakers:
        items = []
        for cand in sorted(chunk.candidate_speakers, key=lambda c: str(c.get("speaker") or "")):
            label = str(cand.get("speaker") or "").strip()
            if not label:
                continue
            ov_dur = float(cand.get("overlap_duration_sec") or 0.0)
            items.append(
                SpeakerAssociationItem(
                    scoped_speaker_id=_scoped_speaker_id(chunk.evidence_id, chunk.audio_analysis_id, label),
                    speaker_label=label,
                    overlap_duration_sec=max(0.0, round(ov_dur, 6)),
                    source_segment_id=None,
                    representation="REGULAR",
                )
            )
        if len(items) == 1:
            return items, "ALIGNED_CHUNK_CANDIDATES", "SINGLE_CANDIDATE", False
        if len(items) > 1:
            return items, "ALIGNED_CHUNK_CANDIDATES", "AMBIGUOUS_MULTI_SPEAKER", True

    return [], "UNKNOWN", "UNKNOWN", False


def _normalize_value(entity_type: AudioEntityType, raw_text: str) -> str:
    cleaned = raw_text.strip()
    if entity_type in ("EMAIL", "DOMAIN", "ACCOUNT_HANDLE", "URL"):
        return cleaned.lower()
    if entity_type == "PHONE_CANDIDATE":
        digits = re.sub(r"\D", "", cleaned)
        return f"+{digits}" if cleaned.startswith("+") else digits
    return cleaned


def _extract_raw_matches(text: str) -> List[Tuple[AudioEntityType, ExtractionCategory, str, int, int, str]]:
    matches: List[Tuple[AudioEntityType, ExtractionCategory, str, int, int, str]] = []
    if not text:
        return matches

    # Structured identifiers
    for m in _URL_RE.finditer(text):
        matches.append(("URL", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_url"))
    for m in _EMAIL_RE.finditer(text):
        matches.append(("EMAIL", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_email"))
    for m in _DOMAIN_RE.finditer(text):
        # Skip domains already inside an extracted URL or email
        if any(s <= m.start() and m.end() <= e for t, _, _, s, e, _ in matches if t in ("URL", "EMAIL")):
            continue
        matches.append(("DOMAIN", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_domain"))
    for m in _IP_RE.finditer(text):
        matches.append(("IP_ADDRESS", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_ip"))
    for m in _PHONE_RE.finditer(text):
        if len(re.sub(r"\D", "", m.group(0))) >= 7:
            matches.append(("PHONE_CANDIDATE", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_phone"))
    for m in _HANDLE_RE.finditer(text):
        matches.append(("ACCOUNT_HANDLE", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_handle"))
    for m in _DATE_RE.finditer(text):
        matches.append(("DATE_MENTION", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_date"))
    for m in _TIME_RE.finditer(text):
        matches.append(("TIME_MENTION", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_time"))
    for m in _FILE_PATH_RE.finditer(text):
        if any(s <= m.start() and m.end() <= e for t, _, _, s, e, _ in matches if t == "URL"):
            continue
        matches.append(("FILE_PATH", "STRUCTURED_IDENTIFIER", m.group(0), m.start(), m.end(), "regex_file_path"))

    # Limited English heuristic mentions (explicitly separated from structured identifiers)
    for m in _PERSON_PREFIX_RE.finditer(text):
        matches.append(("PERSON_MENTION", "HEURISTIC_MENTION", m.group(1), m.start(1), m.end(1), "heuristic_person_prefix"))
    for m in _ORG_HINT_RE.finditer(text):
        matches.append(("ORGANIZATION_MENTION", "HEURISTIC_MENTION", m.group(1), m.start(1), m.end(1), "heuristic_org_suffix"))
    for m in _LOCATION_HINT_RE.finditer(text):
        matches.append(("LOCATION_MENTION", "HEURISTIC_MENTION", m.group(1), m.start(1), m.end(1), "heuristic_location_prep"))

    return matches


def extract_mentions_from_bundle(
    bundle: AudioObservationBundle,
    *,
    existing_mention_ids: Optional[set[str]] = None,
) -> List[AudioEntityMention]:
    """
    Extracts deterministic, provenance-preserving `AudioEntityMention` items from
    an `AudioObservationBundle`. Deduplicates by deterministic `mention_id`.
    """
    if bundle.analysis_status not in ("COMPLETED", "PARTIAL"):
        return []

    regular_diar = [
        o for o in bundle.observations
        if o.observation_type == "AUDIO_SPEAKER_SEGMENT"
        and o.segment_representation == "REGULAR"
        and o.counts_as_independent_evidence
    ]
    transcript_chunks = [
        o for o in bundle.observations
        if o.observation_type == "AUDIO_TRANSCRIPT_CHUNK"
        and (o.transcript_text or "").strip()
    ]

    seen_ids = set(existing_mention_ids or ())
    results: List[AudioEntityMention] = []

    for chunk in transcript_chunks:
        text = chunk.transcript_text or ""
        spk_items, spk_method, spk_status, spk_ambig = _associate_speakers(chunk, regular_diar)
        raw_matches = _extract_raw_matches(text)

        for ent_type, ext_cat, raw_val, c_start, c_end, method in raw_matches:
            mid = deterministic_mention_id(
                case_id=chunk.case_id,
                evidence_id=chunk.evidence_id,
                audio_analysis_id=chunk.audio_analysis_id,
                source_observation_id=chunk.observation_id,
                entity_type=ent_type,
                char_start=c_start,
                char_end=c_end,
                raw_text=raw_val,
            )
            if mid in seen_ids:
                continue
            seen_ids.add(mid)

            lims = [
                "Machine-generated transcript mention; requires human verification.",
                "Relative audio offsets reflect the containing transcript chunk, not word-level timing.",
                _MULTILINGUAL_LIMITATION,
            ]
            if ext_cat == "HEURISTIC_MENTION":
                lims.append("Extracted via heuristic pattern matching; not a confirmed named entity.")
            if ent_type in ("DATE_MENTION", "TIME_MENTION"):
                lims.append("Mentioned date/time inside speech does NOT establish the recording timestamp.")
            if spk_ambig:
                lims.append("Transcript chunk overlaps multiple anonymous speakers; attribution is ambiguous.")
            if spk_status == "UNKNOWN":
                lims.append("No overlapping regular diarization segment available for speaker association.")

            results.append(
                AudioEntityMention(
                    mention_id=mid,
                    case_id=chunk.case_id,
                    evidence_id=chunk.evidence_id,
                    audio_analysis_id=chunk.audio_analysis_id,
                    source_observation_id=chunk.observation_id,
                    source_finding_id=chunk.source_finding_id,
                    entity_type=ent_type,
                    extraction_category=ext_cat,
                    raw_text=raw_val,
                    normalized_value=_normalize_value(ent_type, raw_val),
                    char_start=c_start,
                    char_end=c_end,
                    start_offset_sec=chunk.start_offset_sec,
                    end_offset_sec=chunk.end_offset_sec,
                    timestamp_precision=chunk.timestamp_precision,
                    absolute_start_timestamp=chunk.absolute_start_timestamp,
                    absolute_end_timestamp=chunk.absolute_end_timestamp,
                    speaker_associations=spk_items,
                    speaker_association_method=spk_method,
                    speaker_association_status=spk_status,
                    is_speaker_ambiguous=spk_ambig,
                    extraction_method=method,
                    detected_language=chunk.detected_language,
                    source_model=chunk.source_model,
                    source_model_revision=chunk.source_model_revision,
                    input_evidence_sha256=chunk.input_evidence_sha256,
                    verification_status=chunk.verification_status,
                    limitations=lims,
                )
            )
    return results
