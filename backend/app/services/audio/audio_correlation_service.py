"""
Audio Evidence Correlation Engine — Integrates audio forensics outputs with ForensiQ's
case evidence, findings, and investigator-in-the-loop review workflow.

FORENSIC PRINCIPLES:
  - Never automatically conclude two events are causally related from timestamp or keyword match alone.
  - Every correlation records source evidence references, relevant timestamps, correlation method,
    supporting extracted information, confidence score, and verification_status="PENDING_REVIEW".
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.models.audio_evidence import AudioAnalysis, AudioCorrelation
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.services.evidence_service import EvidenceService


CORRELATION_DISCLAIMER = (
    "Correlation indicates potential co-occurrence or shared reference ONLY. "
    "It does not prove causation, identity, or guilt. Requires investigator verification."
)


class AudioCorrelationService:
    @staticmethod
    def _collect_searchable_strings(analysis: AudioAnalysis) -> List[Dict[str, Any]]:
        entities = analysis.extracted_entities or {}
        items: List[Dict[str, Any]] = []
        for field in (
            "persons", "organizations", "locations", "dates",
            "phones", "emails", "handles", "ip_addresses",
        ):
            for entry in entities.get(field, []) or []:
                val = str(entry.get("value", "")).strip()
                if len(val) >= 3:
                    items.append({
                        "entity_type": field,
                        "value": val,
                        "start_sec": entry.get("start_sec"),
                        "end_sec": entry.get("end_sec"),
                        "speaker": entry.get("speaker"),
                    })
        return items

    @classmethod
    async def correlate_analysis_with_case(
        cls,
        db: AsyncSession,
        analysis: AudioAnalysis,
        source_evidence: Evidence,
    ) -> List[AudioCorrelation]:
        """Generates traceable candidate correlations against other evidence and findings in the case."""
        case_id = analysis.case_id
        created: List[AudioCorrelation] = []

        # Clear stale PENDING_REVIEW correlations for the same analysis on re-run (preserve reviewed ones)
        existing_res = await db.execute(
            select(AudioCorrelation).filter(AudioCorrelation.analysis_id == analysis.id)
        )
        for ex in existing_res.scalars().all():
            if ex.verification_status == "PENDING_REVIEW":
                await db.delete(ex)

        ev_res = await db.execute(
            select(Evidence).filter(Evidence.case_id == case_id, Evidence.id != source_evidence.id)
        )
        other_evidence = list(ev_res.scalars().all())

        find_res = await db.execute(
            select(Finding).filter(Finding.case_id == case_id, Finding.evidence_id != source_evidence.id)
        )
        other_findings = list(find_res.scalars().all())
        findings_by_ev: Dict[str, List[Finding]] = {}
        for f in other_findings:
            if f.evidence_id:
                findings_by_ev.setdefault(f.evidence_id, []).append(f)

        searchable = cls._collect_searchable_strings(analysis)
        keywords = [
            e for e in (analysis.extracted_entities or {}).get("keywords", []) or []
            if e.get("value")
        ]

        for target_ev in other_evidence:
            # Build safe text corpus from target findings and readable text artifacts (never binary)
            corpus_parts: List[str] = []
            for f in findings_by_ev.get(target_ev.id, []):
                corpus_parts.append(json.dumps(f.content, default=str))

            if str(target_ev.file_type or "").upper() not in ("IMAGE", "AUDIO"):
                txt, _ = EvidenceService.read_text_artifact({
                    "id": target_ev.id,
                    "file_name": target_ev.file_name,
                    "file_path": target_ev.file_path,
                    "hash_sha256": target_ev.hash_sha256,
                })
                if txt:
                    corpus_parts.append(txt[:200000])

            corpus_low = "\n".join(corpus_parts).lower()
            if not corpus_low:
                continue

            # 1. Structured entity overlap (highest signal)
            matched_entities: List[Dict[str, Any]] = []
            seen_vals = set()
            for ent in searchable:
                v_low = ent["value"].lower()
                if v_low in seen_vals:
                    continue
                if v_low in corpus_low:
                    seen_vals.add(v_low)
                    matched_entities.append(ent)

            if matched_entities:
                timestamps = [
                    {"start_sec": m["start_sec"], "end_sec": m["end_sec"], "speaker": m["speaker"], "match": m["value"]}
                    for m in matched_entities
                    if m.get("start_sec") is not None
                ]
                corr = AudioCorrelation(
                    case_id=case_id,
                    analysis_id=analysis.id,
                    source_evidence_id=source_evidence.id,
                    target_evidence_id=target_ev.id,
                    correlation_method="ENTITY_OVERLAP",
                    summary=(
                        f"Audio transcript references {len(matched_entities)} entity value(s) also found in "
                        f"'{target_ev.file_name}': {', '.join(m['value'] for m in matched_entities[:5])}."
                    ),
                    supporting_data={
                        "source_file_name": source_evidence.file_name,
                        "target_file_name": target_ev.file_name,
                        "matched_entities": matched_entities,
                        "disclaimer": CORRELATION_DISCLAIMER,
                    },
                    relevant_timestamps=timestamps,
                    confidence=min(0.85, round(0.55 + 0.1 * len(matched_entities), 2)),
                    verification_status="PENDING_REVIEW",
                )
                db.add(corr)
                created.append(corr)

            # 2. Keyword co-occurrence reference (explicitly lower confidence, unverified)
            matched_kw = sorted({k["value"] for k in keywords if k["value"].lower() in corpus_low})
            if matched_kw and not matched_entities:
                kw_ts = [
                    {"start_sec": k.get("start_sec"), "end_sec": k.get("end_sec"), "keyword": k.get("value")}
                    for k in keywords
                    if k.get("value") in matched_kw
                ][:10]
                corr = AudioCorrelation(
                    case_id=case_id,
                    analysis_id=analysis.id,
                    source_evidence_id=source_evidence.id,
                    target_evidence_id=target_ev.id,
                    correlation_method="KEYWORD_REFERENCE",
                    summary=(
                        f"Shared forensic keyword(s) ({', '.join(matched_kw[:5])}) appear in both audio transcript "
                        f"and '{target_ev.file_name}'. Requires manual context verification."
                    ),
                    supporting_data={
                        "source_file_name": source_evidence.file_name,
                        "target_file_name": target_ev.file_name,
                        "matched_keywords": matched_kw,
                        "disclaimer": CORRELATION_DISCLAIMER,
                    },
                    relevant_timestamps=kw_ts,
                    confidence=0.45,
                    verification_status="PENDING_REVIEW",
                )
                db.add(corr)
                created.append(corr)

            # 3. Date/timestamp reference overlap with logs/documents
            date_matches = [
                e for e in (analysis.extracted_entities or {}).get("dates", []) or []
                if e.get("value") and e["value"].lower() in corpus_low
            ]
            if date_matches:
                corr = AudioCorrelation(
                    case_id=case_id,
                    analysis_id=analysis.id,
                    source_evidence_id=source_evidence.id,
                    target_evidence_id=target_ev.id,
                    correlation_method="TEMPORAL_PROXIMITY",
                    summary=(
                        f"Date reference(s) spoken in audio ({', '.join(sorted({d['value'] for d in date_matches})[:4])}) "
                        f"also appear in '{target_ev.file_name}'. Temporal match alone does not confirm linkage."
                    ),
                    supporting_data={
                        "source_file_name": source_evidence.file_name,
                        "target_file_name": target_ev.file_name,
                        "matched_dates": date_matches,
                        "disclaimer": CORRELATION_DISCLAIMER,
                    },
                    relevant_timestamps=[
                        {"start_sec": d.get("start_sec"), "end_sec": d.get("end_sec"), "date": d.get("value")}
                        for d in date_matches
                    ],
                    confidence=0.50,
                    verification_status="PENDING_REVIEW",
                )
                db.add(corr)
                created.append(corr)

        # 4. Acoustic event summary timeline reference (intra-evidence, if suspicious pattern detected)
        high_events = [
            e for e in (analysis.audio_events or [])
            if e.get("label") in (
                "glass_breaking_pattern", "alarm_or_siren_pattern",
                "gunshot_like_impulse", "explosion_like_impulse", "human_shouting_or_screaming",
            )
        ]
        if high_events:
            corr = AudioCorrelation(
                case_id=case_id,
                analysis_id=analysis.id,
                source_evidence_id=source_evidence.id,
                target_evidence_id=None,
                correlation_method="ACOUSTIC_PATTERN_TIMELINE_LEAD",
                summary=(
                    f"{len(high_events)} investigation-relevant acoustic pattern(s) detected in "
                    f"'{source_evidence.file_name}'. Cross-check timestamps against CCTV, CAD, or device logs."
                ),
                supporting_data={
                    "source_file_name": source_evidence.file_name,
                    "acoustic_patterns": high_events,
                    "disclaimer": CORRELATION_DISCLAIMER,
                },
                relevant_timestamps=[
                    {"start_sec": e["start_sec"], "end_sec": e["end_sec"], "label": e["label"], "confidence": e["confidence"]}
                    for e in high_events
                ],
                confidence=round(max(e["confidence"] for e in high_events), 3),
                verification_status="PENDING_REVIEW",
            )
            db.add(corr)
            created.append(corr)

        await db.flush()
        return created
