"""
M8C.7E — Deterministic Multimodal Candidate Lead Generator.

Synthesizes explainable, human-reviewable candidate investigative leads from
validated `AudioCandidateCorrelation` records without invoking external LLMs,
fabricating confidence probabilities, inferring guilt/intent/identity, or
persisting canonical `Lead` rows.

Guarantees:
- All leads default to `review_status="PENDING_REVIEW"` and `confidence=None`.
- Deduplicates and groups related correlations by deterministic grouping keys.
- Separates cross-artifact leads from single-recording contextual observations.
- Never generates cross-modal corroboration leads from a single unique content hash.
- Tracks `unknown_hash_evidence_count` separately so missing hashes never inflate
  known unique evidence-content counts.
- Explicitly documents Whisper's substantial Hindi/Tamil error rates and requires
  human transcript verification.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple

from pydantic import BaseModel, ConfigDict, Field

AUDIO_LEAD_SCHEMA_VERSION = "audio_candidate_lead.v1"

AudioLeadCategory = Literal[
    "SHARED_STRUCTURED_IDENTIFIER",
    "MULTI_ARTIFACT_CORROBORATION",
    "CONTEXTUAL_ASSOCIATION",
    "RECORDING_RELATIVE_ACOUSTIC_CONTEXT",
    "TRUSTED_TEMPORAL_ASSOCIATION",
]

_WHISPER_LANG_CAVEAT = (
    "Machine-generated transcript requires independent human verification; "
    "Whisper Small FP32 baseline error rates on Hindi (~54.4% WER) and Tamil (~76.2% WER) "
    "remain substantial (see docs/WHISPER_RUNTIME_SELECTION.md)."
)


def _deterministic_lead_id(grouping_key: str) -> str:
    digest = hashlib.sha256(grouping_key.encode("utf-8")).hexdigest()[:20].upper()
    return f"ALEAD-{digest}"


class _StrictLeadModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LeadSupportSummary(_StrictLeadModel):
    observation_count: int = 0
    evidence_record_count: int = 0
    known_unique_content_count: int = 0
    unknown_hash_evidence_count: int = 0


class AudioCandidateLead(_StrictLeadModel):
    schema_version: Literal["audio_candidate_lead.v1"] = AUDIO_LEAD_SCHEMA_VERSION
    lead_id: str
    case_id: str
    lead_category: AudioLeadCategory
    title: str
    summary: str
    explanation: str

    supporting_correlation_ids: List[str] = Field(default_factory=list)
    supporting_observation_ids: List[str] = Field(default_factory=list)
    supporting_entity_mention_ids: List[str] = Field(default_factory=list)
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    selected_audio_analysis_ids: List[str] = Field(default_factory=list)
    source_finding_references: List[str] = Field(default_factory=list)

    model_provenance: List[Dict[str, Optional[str]]] = Field(default_factory=list)
    matching_methods: List[str] = Field(default_factory=list)
    support_summary: LeadSupportSummary

    verification_status: Literal["UNVERIFIED_CANDIDATE", "LEGACY_UNVERIFIED"] = "UNVERIFIED_CANDIDATE"
    review_status: Literal["PENDING_REVIEW"] = "PENDING_REVIEW"
    confidence: None = None
    lead_generation_method: str = "deterministic_audio_correlation_grouping_v1"

    limitations: List[str] = Field(default_factory=list)
    alternative_explanations: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)


class AudioLeadGenerationResult(_StrictLeadModel):
    schema_version: Literal["audio_candidate_lead.v1"] = AUDIO_LEAD_SCHEMA_VERSION
    case_id: str
    candidate_leads: List[AudioCandidateLead] = Field(default_factory=list)
    excluded_correlations: List[Dict[str, Any]] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _compute_support(corrs: Sequence[Dict[str, Any]]) -> LeadSupportSummary:
    obs_ids: Set[str] = set()
    ev_ids: Set[str] = set()
    known_hashes: Set[str] = set()
    unknown_hash_evs: Set[str] = set()

    for c in corrs:
        for ok in ("source_observation_id", "target_observation_id"):
            if c.get(ok):
                obs_ids.add(str(c[ok]))
        src_ev = str(c.get("source_evidence_id") or "")
        src_sha = c.get("source_evidence_sha256")
        if src_ev:
            ev_ids.add(src_ev)
            if src_sha:
                known_hashes.add(str(src_sha).upper())
            else:
                unknown_hash_evs.add(src_ev)
        tgt_ev = str(c.get("target_evidence_id") or "")
        tgt_sha = c.get("target_evidence_sha256")
        if tgt_ev:
            ev_ids.add(tgt_ev)
            if tgt_sha:
                known_hashes.add(str(tgt_sha).upper())
            else:
                unknown_hash_evs.add(tgt_ev)

    return LeadSupportSummary(
        observation_count=len(obs_ids),
        evidence_record_count=len(ev_ids),
        known_unique_content_count=len(known_hashes),
        unknown_hash_evidence_count=len(unknown_hash_evs),
    )


def generate_audio_candidate_leads(
    *,
    case_id: str,
    candidate_correlations: Sequence[Dict[str, Any]],
    active_analysis_keys: Optional[Set[Tuple[str, str]]] = None,
) -> AudioLeadGenerationResult:
    """
    Deterministically groups validated `AudioCandidateCorrelation` dicts into
    explainable, unverified, human-reviewable `AudioCandidateLead` objects.
    """
    grouped: Dict[str, Tuple[AudioLeadCategory, str, List[Dict[str, Any]]]] = {}
    excluded: List[Dict[str, Any]] = []
    warnings: List[str] = []

    for c in candidate_correlations:
        if not isinstance(c, dict):
            continue
        if str(c.get("case_id") or "") != str(case_id):
            excluded.append({"correlation_id": c.get("correlation_id"), "reason": "CROSS_CASE_CORRELATION"})
            continue
        src_ev = str(c.get("source_evidence_id") or "")
        src_an = str(c.get("source_audio_analysis_id") or "")
        if active_analysis_keys is not None and (src_ev, src_an) not in active_analysis_keys:
            excluded.append({"correlation_id": c.get("correlation_id"), "reason": "STALE_OR_UNSELECTED_ANALYSIS"})
            continue

        ctype = str(c.get("correlation_type") or "")
        norm_val = str(c.get("normalized_matching_value") or "").strip()

        if ctype in ("EXACT_IDENTIFIER_MATCH", "NORMALIZED_IDENTIFIER_MATCH"):
            category: AudioLeadCategory = "SHARED_STRUCTURED_IDENTIFIER"
            gkey = f"{case_id}|{category}|{norm_val}"
            label = norm_val or "identifier"
        elif ctype == "HEURISTIC_CONTEXTUAL_ASSOCIATION":
            category = "CONTEXTUAL_ASSOCIATION"
            gkey = f"{case_id}|{category}|{norm_val}"
            label = norm_val or "contextual_term"
        elif ctype == "WITHIN_RECORDING_TEMPORAL_OVERLAP":
            if norm_val == "simultaneous_speech_overlap":
                continue  # Speaker overlap alone is not a standalone lead
            category = "RECORDING_RELATIVE_ACOUSTIC_CONTEXT"
            gkey = f"{case_id}|{category}|{src_ev}|{src_an}|{norm_val}"
            label = norm_val or "acoustic_pattern"
        elif ctype == "ABSOLUTE_TEMPORAL_OVERLAP":
            category = "TRUSTED_TEMPORAL_ASSOCIATION"
            gkey = f"{case_id}|{category}|{src_ev}|{src_an}|{norm_val}"
            label = norm_val or "utc_overlap"
        else:
            # Skip ungrouped legacy persisted correlations to prevent double-counting
            excluded.append({"correlation_id": c.get("correlation_id"), "reason": "PERSISTED_CORRELATION_NOT_PROMOTED"})
            continue

        grouped.setdefault(gkey, (category, label, []))[2].append(c)

    leads: List[AudioCandidateLead] = []
    for gkey in sorted(grouped.keys()):
        category, label, corrs = grouped[gkey]
        support = _compute_support(corrs)

        # Promote shared identifier to MULTI_ARTIFACT_CORROBORATION ONLY when >= 3 known unique contents
        final_cat: AudioLeadCategory = category
        if category == "SHARED_STRUCTURED_IDENTIFIER" and support.known_unique_content_count >= 3:
            final_cat = "MULTI_ARTIFACT_CORROBORATION"

        # Missing hashes can NEVER establish independent cross-artifact corroboration.
        # Require >= 2 known unique content hashes for SHARED_STRUCTURED_IDENTIFIER
        # and >= 3 for MULTI_ARTIFACT_CORROBORATION.
        if final_cat in ("SHARED_STRUCTURED_IDENTIFIER", "MULTI_ARTIFACT_CORROBORATION"):
            if support.known_unique_content_count < 2:
                if support.unknown_hash_evidence_count > 0:
                    final_cat = "CONTEXTUAL_ASSOCIATION"
                else:
                    excluded.append({"group_key": gkey, "reason": "SINGLE_UNIQUE_CONTENT_ONLY"})
                    continue

        corr_ids = sorted({str(c["correlation_id"]) for c in corrs if c.get("correlation_id")})
        obs_ids = sorted({
            str(c[k]) for c in corrs for k in ("source_observation_id", "target_observation_id") if c.get(k)
        })
        mention_ids = sorted({str(c["source_entity_mention_id"]) for c in corrs if c.get("source_entity_mention_id")})
        ev_ids = sorted({
            str(c[k]) for c in corrs for k in ("source_evidence_id", "target_evidence_id") if c.get(k)
        })
        an_ids = sorted({str(c["source_audio_analysis_id"]) for c in corrs if c.get("source_audio_analysis_id")})
        finding_refs = sorted({
            str(fr) for c in corrs for fr in (c.get("source_finding_references") or []) if fr
        })
        methods = sorted({str(c["matching_method"]) for c in corrs if c.get("matching_method")})
        models_seen = {
            (c.get("source_model"), c.get("source_model_revision"))
            for c in corrs if c.get("source_model")
        }
        model_prov = [{"model": m, "revision": r} for m, r in sorted(models_seen, key=lambda x: (x[0] or "", x[1] or ""))]
        ver_status: Literal["UNVERIFIED_CANDIDATE", "LEGACY_UNVERIFIED"] = (
            "LEGACY_UNVERIFIED" if any(c.get("verification_status") == "LEGACY_UNVERIFIED" for c in corrs) else "UNVERIFIED_CANDIDATE"
        )

        if final_cat == "MULTI_ARTIFACT_CORROBORATION":
            title = f"Multi-artifact identifier candidate: {label}"
            summary = f"Identifier '{label}' appears across {support.known_unique_content_count} distinct evidence content hash(es) including audio."
            explanation = "Multiple artifacts share a normalized structured identifier. Requires human review of audio transcript and source context."
            alts = ["Shared identifier may belong to a third party, role account, or coincidental transcription error."]
            actions = ["Manually listen to the linked audio segment(s) and verify the exact spoken identifier.", "Confirm account ownership using authoritative records."]
        elif final_cat == "SHARED_STRUCTURED_IDENTIFIER":
            title = f"Shared identifier candidate: {label}"
            summary = f"Identifier '{label}' matches between audio transcript and case evidence ({support.evidence_record_count} evidence record(s))."
            explanation = "Deterministic type-compatible identifier matching linked an unverified audio mention to a case entity."
            alts = ["ASR transcription error, spoofed/shared identifier, or benign mention."]
            actions = ["Replay source audio chunk to confirm transcript accuracy before relying on this link."]
        elif final_cat == "CONTEXTUAL_ASSOCIATION":
            title = f"Contextual association (heuristic): {label}"
            summary = f"Heuristic contextual overlap on '{label}' across audio and text artifacts."
            explanation = "Case-insensitive heuristic mention match; weak signal only and does NOT merge identities."
            alts = ["Different individuals or locations may share the same name or reference."]
            actions = ["Verify whether both mentions refer to the same real-world entity using independent evidence."]
        elif final_cat == "RECORDING_RELATIVE_ACOUSTIC_CONTEXT":
            title = f"Recording-relative acoustic pattern: {label}"
            summary = f"Unconfirmed acoustic pattern '{label}' overlaps speech within the same recording."
            explanation = "Within-recording temporal overlap between a Whisper transcript chunk and an AST event window. NOT cross-artifact corroboration."
            alts = ["Background/environmental sound unrelated to the speaker or conversation."]
            actions = ["Listen to the overlapping recording-relative offsets to evaluate the actual sound source."]
        else:
            title = f"Trusted UTC temporal association: {label}"
            summary = "Audio observation with server-trusted UTC anchor overlaps a timezone-aware case timeline event."
            explanation = "Derived absolute UTC interval overlapped a compatible UTC event timestamp."
            alts = ["Coincidental temporal overlap does not establish causation."]
            actions = ["Verify independent source clocks and inspect event context."]

        leads.append(
            AudioCandidateLead(
                lead_id=_deterministic_lead_id(gkey),
                case_id=case_id,
                lead_category=final_cat,
                title=title,
                summary=summary,
                explanation=explanation,
                supporting_correlation_ids=corr_ids,
                supporting_observation_ids=obs_ids,
                supporting_entity_mention_ids=mention_ids,
                supporting_evidence_ids=ev_ids,
                selected_audio_analysis_ids=an_ids,
                source_finding_references=finding_refs,
                model_provenance=model_prov,
                matching_methods=methods,
                support_summary=support,
                verification_status=ver_status,
                limitations=[
                    "Candidate lead for human review only; does not establish identity, causation, intent, or guilt.",
                    _WHISPER_LANG_CAVEAT,
                ],
                alternative_explanations=alts,
                recommended_actions=actions,
            )
        )

    return AudioLeadGenerationResult(
        case_id=case_id,
        candidate_leads=leads,
        excluded_correlations=excluded,
        warnings=warnings,
    )
