"""
Phase 8D, Milestone 4A — Provider-Independent LLM Reasoning Infrastructure.

Security & Forensic Guarantees:
- External LLM calls are DISABLED by default (LLM_ENABLED=false).
- Never prints, logs, or returns API keys or credentials.
- Treats all forensic excerpts as UNTRUSTED quoted data (prompt-injection defense).
- Strict Pydantic request/response contracts (forensiq.reasoning.*.v1).
- Citation existence + same-case validation (claim-level verification interface
  prepared for Milestone 4B).
- Automatic deterministic fallback on disabled/missing-key/invalid-config/timeout/
  rate-limit/schema-error/citation-failure (llm_used remains False!).
"""
from __future__ import annotations

import abc
import re
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, Field, ValidationError

_SECRET_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)\s*[:=]\s*['\"]?[^\s'\",;]+"),
    re.compile(r"(?i)bearer\s+[a-z0-9\-._~+/]+=*"),
]


def redact_secrets(text: str) -> str:
    """Redacts credential-like key/value pairs and bearer tokens before context export."""
    out = text or ""
    for pat in _SECRET_PATTERNS:
        out = pat.sub("<REDACTED_SECRET>", out)
    return out


def wrap_untrusted_excerpt(text: str, max_chars: int = 400) -> str:
    """Quotes untrusted forensic text inside explicit data delimiters."""
    cleaned = redact_secrets(text).replace("```", "'''")[:max_chars]
    return f"<<<UNTRUSTED_FORENSIC_DATA>>>\n{cleaned}\n<<<END_UNTRUSTED_FORENSIC_DATA>>>"


# =========================================================================
# Structured Request & Response Contracts (v1)
# =========================================================================

class ReasoningRequest(BaseModel):
    request_schema: str = "forensiq.reasoning.request.v1"
    case_id: str
    verified_observations: List[Dict[str, Any]] = Field(default_factory=list)
    activity_chains: List[Dict[str, Any]] = Field(default_factory=list)
    supporting_findings: List[Dict[str, Any]] = Field(default_factory=list)
    existing_hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    redacted_communication_excerpts: List[str] = Field(default_factory=list)
    contradictory_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    negative_findings: List[str] = Field(default_factory=list)
    available_readonly_tools: List[str] = Field(
        default_factory=lambda: ["get_activity_by_id", "get_relationship_by_id", "get_evidence_metadata"]
    )
    allowed_citation_ids: List[str] = Field(default_factory=list)
    uncertainty_policy: str = "Preserve UNKNOWN_LOCAL timestamps; no criminal attribution or invented facts."


class CandidateHypothesis(BaseModel):
    statement: str
    supporting_citation_ids: List[str] = Field(default_factory=list)
    contradictory_citation_ids: List[str] = Field(default_factory=list)
    alternative_explanations: List[str] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)
    proposed_actions: List[str] = Field(default_factory=list)
    confidence_rationale: str = ""
    claim_level_verification_status: str = "PENDING_M4B_VERIFICATION"


class ReasoningResponse(BaseModel):
    response_schema: str = "forensiq.reasoning.response.v1"
    case_id: str
    candidate_hypotheses: List[CandidateHypothesis] = Field(default_factory=list)
    requested_tool_calls: List[Dict[str, Any]] = Field(default_factory=list)
    insufficient_evidence: bool = False
    usage: Dict[str, Any] = Field(default_factory=dict)


# =========================================================================
# Context Builder (relevance-selected, secret-redacted, bounded)
# =========================================================================

def build_reasoning_context(
    *,
    case_id: str,
    activities: List[Dict[str, Any]],
    activity_chains: List[Dict[str, Any]],
    supporting_findings: List[Dict[str, Any]],
    existing_hypotheses: List[Dict[str, Any]],
    negative_findings: List[str],
    raw_excerpts: Optional[List[str]] = None,
    max_observations: int = 40,
    max_excerpts: int = 10,
) -> ReasoningRequest:
    """
    Constructs a bounded, secret-redacted ReasoningRequest strictly scoped to case_id.
    Selects high-relevance observations (linked to chains/relationships) rather than
    sending raw bulk registry/config records.
    """
    scoped_acts = [a for a in activities if a.get("case_id") == case_id]
    # Prioritize activities participating in relationships, then lifecycle events
    ranked = sorted(
        scoped_acts,
        key=lambda a: (-(len(a.get("relationship_ids") or [])), str(a.get("activity_category") or "")),
    )[:max_observations]

    compact_obs = [
        {
            "activity_id": a.get("activity_id"),
            "category": a.get("activity_category"),
            "action": a.get("action"),
            "object": a.get("application_or_object"),
            "timestamp": a.get("normalized_timestamp") or a.get("original_timestamp"),
            "uncertainty": a.get("timestamp_uncertainty"),
            "evidence_ids": a.get("supporting_evidence_ids", []),
            "relationship_ids": a.get("relationship_ids", []),
        }
        for a in ranked
    ]

    allowed_ids: Set[str] = set()
    for a in ranked:
        if a.get("activity_id"):
            allowed_ids.add(str(a["activity_id"]))
        allowed_ids.update(str(x) for x in a.get("supporting_evidence_ids", []))
        allowed_ids.update(str(x) for x in a.get("supporting_record_ids", []))
        allowed_ids.update(str(x) for x in a.get("relationship_ids", []))
    for ch in activity_chains:
        if ch.get("chain_id"):
            allowed_ids.add(str(ch["chain_id"]))
        allowed_ids.update(str(x) for x in ch.get("supporting_evidence_ids", []))
        allowed_ids.update(str(x) for x in ch.get("supporting_record_ids", []))
        allowed_ids.update(str(x) for x in ch.get("relationship_ids", []))
    for sf in supporting_findings:
        if sf.get("finding_id"):
            allowed_ids.add(str(sf["finding_id"]))
        allowed_ids.update(str(x) for x in sf.get("supporting_evidence_ids", []))
        allowed_ids.update(str(x) for x in sf.get("supporting_relationship_ids", []))

    safe_excerpts = [wrap_untrusted_excerpt(ex) for ex in (raw_excerpts or [])[:max_excerpts] if ex]

    return ReasoningRequest(
        case_id=case_id,
        verified_observations=compact_obs,
        activity_chains=[c for c in activity_chains],
        supporting_findings=[s for s in supporting_findings if s.get("case_id") == case_id],
        existing_hypotheses=[h for h in existing_hypotheses if h.get("case_id") == case_id],
        redacted_communication_excerpts=safe_excerpts,
        negative_findings=list(negative_findings),
        allowed_citation_ids=sorted(allowed_ids),
    )


# =========================================================================
# Citation Validator (existence + same-case check)
# =========================================================================

def validate_reasoning_citations(request: ReasoningRequest, response: ReasoningResponse) -> List[str]:
    """
    Returns list of validation errors (empty list => valid).
    Verifies same case_id and that every cited ID exists in request.allowed_citation_ids.
    """
    errors: List[str] = []
    if response.case_id != request.case_id:
        errors.append(f"Case mismatch: response case_id={response.case_id} != request case_id={request.case_id}")
    allowed = set(request.allowed_citation_ids)
    for idx, hyp in enumerate(response.candidate_hypotheses):
        for cid in hyp.supporting_citation_ids + hyp.contradictory_citation_ids:
            if cid not in allowed:
                errors.append(f"Hypothesis[{idx}] cites unknown/out-of-case ID '{cid}'.")
    return errors


# =========================================================================
# Provider-Independent Adapter Interface & Safe Fallback Runner
# =========================================================================

class ReasoningProvider(abc.ABC):
    provider_name: str = "abstract"

    @abc.abstractmethod
    def reason(self, request: ReasoningRequest, *, timeout_seconds: int = 30) -> Dict[str, Any]:
        """Returns raw dict conforming to ReasoningResponse schema."""


class DisabledReasoningProvider(ReasoningProvider):
    provider_name = "disabled"

    def reason(self, request: ReasoningRequest, *, timeout_seconds: int = 30) -> Dict[str, Any]:
        raise RuntimeError("LLM reasoning is disabled (LLM_ENABLED=false).")


class MockReasoningProvider(ReasoningProvider):
    """Deterministic test double — zero external network calls."""

    def __init__(self, payload: Optional[Dict[str, Any]] = None, error: Optional[Exception] = None) -> None:
        self.provider_name = "mock"
        self._payload = payload
        self._error = error

    def reason(self, request: ReasoningRequest, *, timeout_seconds: int = 30) -> Dict[str, Any]:
        if self._error is not None:
            raise self._error
        return self._payload or {
            "response_schema": "forensiq.reasoning.response.v1",
            "case_id": request.case_id,
            "candidate_hypotheses": [],
            "insufficient_evidence": True,
            "usage": {"provider": "mock", "input_tokens": 0, "output_tokens": 0},
        }


def resolve_reasoning_provider(
    *,
    llm_enabled: bool = False,
    provider: str = "",
    api_key: Optional[str] = None,
    model: str = "",
    max_output_tokens: int = 2000,
) -> ReasoningProvider:
    """Factory that fails safe to DisabledReasoningProvider when disabled or misconfigured."""
    if not llm_enabled:
        return DisabledReasoningProvider()
    p = (provider or "").strip().lower()
    if p in ("gemini", "google"):
        if not (api_key or "").strip():
            return DisabledReasoningProvider()
        from app.services.gemini_provider import DEFAULT_RECOMMENDED_GEMINI_MODEL, GeminiProviderAdapter
        return GeminiProviderAdapter(
            api_key=api_key or "",
            model=model or DEFAULT_RECOMMENDED_GEMINI_MODEL,
            max_output_tokens=max_output_tokens,
        )
    if p == "openai" and not (api_key or "").strip():
        return DisabledReasoningProvider()
    return DisabledReasoningProvider()


def run_reasoning_with_fallback(
    request: ReasoningRequest,
    provider: ReasoningProvider,
    *,
    timeout_seconds: int = 30,
    max_retries: int = 1,
) -> Dict[str, Any]:
    """
    Executes reasoning with bounded retries, Pydantic validation, and strict
    citation checking. Always falls back safely to llm_used=False on any failure.
    """
    last_error: Optional[str] = None
    last_usage: Optional[Dict[str, Any]] = None
    last_error_paths: List[str] = []
    attempts = 0
    for _ in range(max(1, max_retries + 1)):
        attempts += 1
        raw: Optional[Dict[str, Any]] = None
        try:
            raw = provider.reason(request, timeout_seconds=timeout_seconds)
            if isinstance(raw, dict) and isinstance(raw.get("usage"), dict):
                last_usage = dict(raw["usage"])
            validated = ReasoningResponse.model_validate(raw)
            cite_errors = validate_reasoning_citations(request, validated)
            if cite_errors:
                return {
                    "llm_used": False,
                    "fallback_reason": "CITATION_VALIDATION_FAILED",
                    "errors": cite_errors,
                    "error_paths": [],
                    "usage": last_usage,
                    "attempts": attempts,
                    "response": None,
                }
            return {
                "llm_used": True,
                "fallback_reason": None,
                "errors": [],
                "error_paths": [],
                "usage": validated.usage or last_usage,
                "attempts": attempts,
                "response": validated.model_dump(),
            }
        except ValidationError as exc:
            last_error_paths = [
                f"{'.'.join(str(p) for p in err.get('loc', []))}:{err.get('type', 'invalid')}"
                for err in exc.errors()[:10]
            ]
            last_error = f"SCHEMA_VALIDATION_FAILED: {exc.error_count()} error(s)"
            break
        except TimeoutError:
            last_error = "PROVIDER_TIMEOUT"
        except Exception as exc:
            last_error = f"PROVIDER_ERROR: {type(exc).__name__}"
            if "disabled" in str(exc).lower():
                break

    return {
        "llm_used": False,
        "fallback_reason": last_error or "UNKNOWN_FAILURE",
        "errors": [last_error] if last_error else [],
        "error_paths": last_error_paths,
        "usage": last_usage,
        "attempts": attempts,
        "response": None,
    }
