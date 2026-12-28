"""
Structured Entity Extraction for Audio Transcripts.

Reuses ForensiQ's TextEntityExtractor patterns (handles, emails, phones, IPs, timestamps, crypto wallets)
plus lightweight heuristic extraction for dates, times, organizations, and locations (and optional spaCy NER
if installed). Every entity keeps its source transcript segment timestamp and anonymous speaker label.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List


DATE_RE = re.compile(
    r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}(?:,?\s+\d{4})?)\b",
    re.IGNORECASE,
)
TIME_RE = re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?:\s?[ap]\.?m\.?)?\b", re.IGNORECASE)
PHONE_RE = re.compile(r"\+?\d{1,4}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
HANDLE_RE = re.compile(r"(?<![a-zA-Z0-9._%+-])@[a-zA-Z][a-zA-Z0-9_]{2,29}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LOCATION_HINT_RE = re.compile(
    r"\b(?:at|in|near|from|to)\s+([A-Z][a-zA-Z]+(?:\s+[A-Z][a-zA-Z]+){0,2})"
)
ORG_HINT_RE = re.compile(
    r"\b([A-Z][a-zA-Z0-9&]+(?:\s+[A-Z][a-zA-Z0-9&]+){0,3}\s+(?:Ltd|Inc|Corp|LLC|Bank|Police|Station|Hospital|Dept|Department|Agency|University))\b"
)


def extract_entities_from_transcript(
    transcript_segments: List[Dict[str, Any]],
    full_transcript: str = "",
) -> Dict[str, Any]:
    """Extracts typed entities with segment-level timestamps and anonymous speaker provenance."""
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "persons": [],
        "organizations": [],
        "locations": [],
        "dates": [],
        "times": [],
        "phones": [],
        "emails": [],
        "handles": [],
        "ip_addresses": [],
        "keywords": [],
    }
    seen = {k: set() for k in buckets}

    def _add(bucket: str, value: str, seg: Dict[str, Any], method: str) -> None:
        cleaned = value.strip(" .,;:!?\"'")
        if not cleaned:
            return
        key = (cleaned.lower(), seg.get("start_sec"), seg.get("speaker"))
        if key in seen[bucket]:
            return
        seen[bucket].add(key)
        buckets[bucket].append({
            "value": cleaned,
            "start_sec": seg.get("start_sec"),
            "end_sec": seg.get("end_sec"),
            "speaker": seg.get("speaker"),
            "extraction_method": method,
        })

    segs = transcript_segments if transcript_segments else (
        [{"text": full_transcript, "start_sec": 0.0, "end_sec": None, "speaker": None}]
        if full_transcript
        else []
    )

    nlp = None
    try:
        import spacy  # type: ignore
        nlp = spacy.load("en_core_web_sm")
    except Exception:
        nlp = None

    for seg in segs:
        text = seg.get("text") or ""
        if not text.strip():
            continue

        for m in DATE_RE.findall(text):
            _add("dates", m, seg, "regex_date")
        for m in TIME_RE.findall(text):
            _add("times", m, seg, "regex_time")
        for m in EMAIL_RE.findall(text):
            _add("emails", m, seg, "regex_email")
        for m in HANDLE_RE.findall(text):
            _add("handles", m, seg, "regex_handle")
        for m in IP_RE.findall(text):
            _add("ip_addresses", m, seg, "regex_ip")
        for m in PHONE_RE.findall(text):
            if len(re.sub(r"\D", "", m)) >= 7:
                _add("phones", m, seg, "regex_phone")
        for m in ORG_HINT_RE.findall(text):
            _add("organizations", m, seg, "heuristic_org_suffix")
        for m in LOCATION_HINT_RE.findall(text):
            _add("locations", m, seg, "heuristic_prep_location")

        if nlp is not None:
            doc = nlp(text)
            for ent in doc.ents:
                if ent.label_ == "PERSON":
                    _add("persons", ent.text, seg, "spacy_ner")
                elif ent.label_ == "ORG":
                    _add("organizations", ent.text, seg, "spacy_ner")
                elif ent.label_ in ("GPE", "LOC", "FAC"):
                    _add("locations", ent.text, seg, "spacy_ner")
                elif ent.label_ == "DATE":
                    _add("dates", ent.text, seg, "spacy_ner")

    # Simple high-signal forensic keyword list (stored separately as unverified references)
    suspicious_terms = {
        "password", "transfer", "wire", "bitcoin", "delete", "server",
        "meet", "weapon", "alarm", "break", "cash", "vault", "ssh", "root",
    }
    for seg in segs:
        words = set(re.findall(r"\b[a-zA-Z]{3,}\b", (seg.get("text") or "").lower()))
        for term in sorted(words & suspicious_terms):
            _add("keywords", term, seg, "keyword_scan")

    total = sum(len(v) for v in buckets.values())
    return {
        **buckets,
        "total_entities": total,
        "ner_engine": "spacy_en_core_web_sm" if nlp is not None else "regex_heuristic",
    }
