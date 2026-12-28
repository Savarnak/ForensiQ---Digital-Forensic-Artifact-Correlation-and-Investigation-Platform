"""
Phase 8D, Milestone 4C — Goal-Driven Adaptive Reasoning & Novelty Evaluator.

Fixes the Milestone 4B.2 root causes:
1. Supplies explicit, neutral investigation objectives (no criminal assumptions).
2. Enables a genuine bounded 2-pass adaptive loop:
   Pass 1 (initial context + objectives) -> optional read-only tool requests
   -> BoundedInvestigationToolbox (max 6 calls, case-isolated, redacted)
   -> Pass 2 (revised hypotheses incorporating retrieved evidence)
   -> deterministic claim verification + novelty classification.
3. Enforces input token budget BEFORE sending any payload.
4. Evaluates novelty deterministically (PARAPHRASE vs NEW_* categories).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from app.services.claim_verifier import verify_candidate_claim
from app.services.investigation_tools import BoundedInvestigationToolbox
from app.services.llm_reasoning import (
    CandidateHypothesis,
    ReasoningProvider,
    ReasoningRequest,
    ReasoningResponse,
    run_reasoning_with_fallback,
)

DEFAULT_INVESTIGATION_OBJECTIVES: List[Dict[str, str]] = [
    {
        "id": "OBJ-ACTIVITY",
        "question": "What sequence of recorded OS, software installation, execution, and deletion activity is supported by the artifacts?",
    },
    {
        "id": "OBJ-NETWORK",
        "question": "What temporal or structural associations exist between network-related application execution and captured PCAP traffic, without assuming causation?",
    },
    {
        "id": "OBJ-COMMS",
        "question": "What communication records exist across mIRC, Outlook Express DBX, and Forte Agent, distinguishing authored messages from downloaded newsgroup content?",
    },
    {
        "id": "OBJ-STORAGE",
        "question": "What references to external/optical storage volumes or remote file hosts are directly recorded, and what remains unverified?",
    },
    {
        "id": "OBJ-GAPS",
        "question": "What inconsistencies, alternative benign explanations, or missing evidence gaps limit investigative conclusions?",
    },
]


def estimate_tokens(text: str) -> int:
    return (len(text or "") + 3) // 4


def enforce_token_budget(request: ReasoningRequest, *, max_input_tokens: int = 12000) -> tuple[bool, int]:
    """Checks serialized request size against max_input_tokens before any provider call."""
    est = estimate_tokens(request.model_dump_json())
    return (est <= max_input_tokens), est


def _tokenize(text: str) -> Set[str]:
    return {w for w in re.findall(r"[a-z0-9]{4,}", (text or "").lower())}


def evaluate_hypothesis_novelty(
    *,
    hypothesis: Dict[str, Any],
    existing_leads: List[Dict[str, Any]],
    existing_hypotheses: Optional[List[Dict[str, Any]]] = None,
    existing_negative_findings: Optional[List[str]] = None,
    newly_retrieved_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Classifies a candidate AI hypothesis relative to ALL existing deterministic
    leads, hypotheses, known negative findings, and newly retrieved IDs.
    Prevents recycled negative findings from inflating novelty as NEW_EVIDENCE_GAP.
    """
    stmt = str(hypothesis.get("statement") or "")
    cited = set(hypothesis.get("supporting_citation_ids") or [])
    h_toks = _tokenize(stmt)

    best_overlap = 0.0
    best_ref_id: Optional[str] = None
    for lead in existing_leads:
        l_text = f"{lead.get('title', '')} {lead.get('plain_language_summary', '')} {lead.get('summary', '')}"
        l_toks = _tokenize(l_text)
        if l_toks and h_toks:
            ov = len(h_toks & l_toks) / max(len(h_toks | l_toks), 1)
            if ov > best_overlap:
                best_overlap = ov
                best_ref_id = lead.get("lead_id")
    for eh in existing_hypotheses or []:
        e_toks = _tokenize(str(eh.get("statement") or ""))
        if e_toks and h_toks:
            ov = len(h_toks & e_toks) / max(len(h_toks | e_toks), 1)
            if ov > best_overlap:
                best_overlap = ov
                best_ref_id = eh.get("hypothesis_id")

    def _limitation_topic(text: str) -> str:
        tl = text.strip().lower()
        if "secevent" in tl or ("security log" in tl and ("0" in tl or "empty" in tl)):
            return "KNOWN_EMPTY_SECURITY_LOG"
        if "dns" in tl and ("0" in tl or "zero" in tl or "no dns" in tl):
            return "KNOWN_PCAP_ZERO_DNS"
        return tl

    known_neg_topics = {_limitation_topic(s) for s in (existing_negative_findings or []) if s}
    hyp_missing = [str(m).strip() for m in (hypothesis.get("missing_evidence") or []) if str(m).strip()]
    novel_missing = [m for m in hyp_missing if _limitation_topic(m) not in known_neg_topics]
    only_existing_limitations = bool(hyp_missing) and len(novel_missing) == 0

    has_newly_retrieved = bool(newly_retrieved_ids and (cited & newly_retrieved_ids))

    if hypothesis.get("contradictory_citation_ids"):
        label = "NEW_COMPETING_HYPOTHESIS"
    elif has_newly_retrieved:
        label = "NEWLY_RETRIEVED_SUPPORTING_EVIDENCE"
    elif best_overlap >= 0.40:
        label = "EXISTING_LEAD_PARAPHRASE"
    elif len(cited) >= 2 and any(c.startswith("WREL-") for c in cited):
        label = "NEW_CROSS_ARTIFACT_CORRELATION"
    elif novel_missing:
        label = "NEW_EVIDENCE_GAP"
    elif only_existing_limitations:
        label = "EXISTING_LIMITATION_PRESERVED"
    elif hypothesis.get("proposed_actions"):
        label = "NEW_ACTIONABLE_RECOMMENDATION"
    else:
        label = "NEW_INTERPRETATION_OF_EXISTING_EVIDENCE"

    return {
        "novelty_class": label,
        "max_token_jaccard_vs_existing": round(best_overlap, 3),
        "closest_existing_id": best_ref_id,
        "novel_missing_evidence_count": len(novel_missing),
        "only_existing_limitations_repeated": only_existing_limitations,
        "citation_count": len(cited),
    }


def _dispatch_tool_call(toolbox: BoundedInvestigationToolbox, call: Dict[str, Any]) -> Dict[str, Any]:
    name = str(call.get("tool") or "")
    args = call.get("args") or {}
    target_id = str(args.get("activity_id") or args.get("relationship_id") or args.get("evidence_id") or args.get("record_id") or call.get("target_id") or "")
    query = str(args.get("query") or call.get("query") or "")
    if name == "get_activity_by_id":
        return toolbox.get_activity_by_id(target_id)
    if name == "get_relationship_by_id":
        return toolbox.get_relationship_by_id(target_id)
    if name == "get_evidence_metadata":
        return toolbox.get_evidence_metadata(target_id)
    if name == "search_normalized_records":
        return toolbox.search_normalized_records(query, int(args.get("limit", 10)))
    if name == "search_timeline":
        return toolbox.search_timeline(query, int(args.get("limit", 10)))
    if name == "retrieve_approved_communication_excerpt":
        return toolbox.retrieve_approved_communication_excerpt(target_id)
    if name == "get_related_activities":
        return toolbox.get_related_activities(target_id, int(args.get("limit", 10)))
    return {"error": f"UNKNOWN_TOOL:{name}"}


def run_bounded_adaptive_reasoning(
    *,
    request: ReasoningRequest,
    provider: ReasoningProvider,
    toolbox: BoundedInvestigationToolbox,
    existing_leads: List[Dict[str, Any]],
    relationships_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
    max_passes: int = 2,
    max_input_tokens: int = 12000,
    timeout_seconds: int = 30,
) -> Dict[str, Any]:
    """
    Runs up to max_passes=2 reasoning passes with optional evidence-gap-driven
    read-only tool retrieval (strictly capped by toolbox.max_tool_calls).
    """
    within_budget, est_tokens = enforce_token_budget(request, max_input_tokens=max_input_tokens)
    if not within_budget:
        return {
            "llm_used": False,
            "provider_kind": provider.provider_name,
            "fallback_reason": f"INPUT_TOKEN_BUDGET_EXCEEDED ({est_tokens} > {max_input_tokens})",
            "passes_executed": 0,
            "tool_calls_used": 0,
            "estimated_input_tokens": est_tokens,
            "verified_hypotheses": [],
            "usage_total": None,
        }

    passes = 0
    current_req = request
    tool_results_log: List[Dict[str, Any]] = []
    last_res: Dict[str, Any] = {}
    total_in = 0
    total_out = 0

    for p_idx in range(1, max(1, min(max_passes, 2)) + 1):
        passes = p_idx
        last_res = run_reasoning_with_fallback(current_req, provider, timeout_seconds=timeout_seconds, max_retries=0)
        usage = last_res.get("usage") or {}
        total_in += int(usage.get("input_tokens") or 0)
        total_out += int(usage.get("output_tokens") or 0)

        if not last_res.get("llm_used"):
            break

        # Optional tool requests attached by adaptive providers (mock or future tool-enabled adapters)
        req_tools = (last_res.get("response") or {}).get("requested_tool_calls") or []
        if not req_tools or p_idx >= max_passes:
            break

        # Execute bounded read-only tool calls and feed safe results into Pass 2
        retrieved_obs: List[Dict[str, Any]] = list(current_req.verified_observations)
        new_allowed = set(current_req.allowed_citation_ids)
        for tc in req_tools:
            tres = _dispatch_tool_call(toolbox, tc)
            tool_results_log.append({"pass": p_idx, "call": tc, "result_status": tres.get("error", "OK")})
            if isinstance(tres, dict) and tres.get("found") and isinstance(tres.get("activity"), dict):
                act = tres["activity"]
                if act.get("activity_id"):
                    new_allowed.add(str(act["activity_id"]))
                retrieved_obs.append({
                    "activity_id": act.get("activity_id"),
                    "category": act.get("activity_category"),
                    "action": act.get("action"),
                    "object": act.get("application_or_object"),
                    "timestamp": act.get("normalized_timestamp") or act.get("original_timestamp"),
                    "evidence_ids": act.get("supporting_evidence_ids", []),
                    "relationship_ids": act.get("relationship_ids", []),
                })
        current_req = current_req.model_copy(
            update={
                "verified_observations": retrieved_obs,
                "allowed_citation_ids": sorted(new_allowed),
            }
        )

    verified_hyps: List[Dict[str, Any]] = []
    newly_retrieved_ids: Set[str] = {
        str(c["call"].get("target_id") or (c["call"].get("args") or {}).get("activity_id") or "")
        for c in tool_results_log
        if c.get("result_status") == "OK"
    } - {""}
    if last_res.get("llm_used") and last_res.get("response"):
        for hdict in last_res["response"].get("candidate_hypotheses", []):
            hobj = CandidateHypothesis.model_validate(hdict)
            verdict = verify_candidate_claim(hypothesis=hobj, request=current_req, relationships_by_id=relationships_by_id)
            novelty = evaluate_hypothesis_novelty(
                hypothesis=hdict,
                existing_leads=existing_leads,
                existing_hypotheses=current_req.existing_hypotheses,
                existing_negative_findings=current_req.negative_findings,
                newly_retrieved_ids=newly_retrieved_ids,
            )
            verified_hyps.append({**hdict, "claim_verification": verdict, "novelty": novelty})

    return {
        "llm_used": bool(last_res.get("llm_used")),
        "provider_kind": provider.provider_name,
        "is_mock": provider.provider_name == "mock",
        "fallback_reason": last_res.get("fallback_reason"),
        "passes_executed": passes,
        "tool_calls_used": toolbox.calls_used,
        "tool_results_log": tool_results_log,
        "estimated_input_tokens": est_tokens,
        "usage_total": {"input_tokens": total_in, "output_tokens": total_out, "total_tokens": total_in + total_out},
        "verified_hypotheses": verified_hyps,
    }
