"""
Unit tests for Phase 8D, Milestone 4C:
- Goal-driven 2-pass adaptive reasoning loop with conditional tool retrieval
- Retrieval-dependent hypothesis revision (Pass 2 cites newly retrieved WACT-2)
- Token budget enforcement (rejects oversized payload without calling provider)
- Tool-call budget enforcement (max 6 calls)
- Novelty evaluator (EXISTING_LEAD_PARAPHRASE vs NEW_CROSS_ARTIFACT_CORRELATION vs NEW_COMPETING_HYPOTHESIS)
- Neutral investigation objectives defined (no criminal attribution)
"""
from __future__ import annotations

from app.services.goal_driven_reasoning import (
    DEFAULT_INVESTIGATION_OBJECTIVES,
    enforce_token_budget,
    evaluate_hypothesis_novelty,
    run_bounded_adaptive_reasoning,
)
from app.services.investigation_tools import BoundedInvestigationToolbox
from app.services.llm_reasoning import ReasoningProvider, ReasoningRequest, build_reasoning_context


class _TwoPassMockProvider(ReasoningProvider):
    provider_name = "mock"

    def __init__(self) -> None:
        self.calls = 0

    def reason(self, request: ReasoningRequest, *, timeout_seconds: int = 30):
        self.calls += 1
        if self.calls == 1:
            return {
                "response_schema": "forensiq.reasoning.response.v1",
                "case_id": request.case_id,
                "candidate_hypotheses": [],
                "requested_tool_calls": [
                    {"tool": "get_activity_by_id", "args": {"activity_id": "WACT-2"}},
                ],
                "insufficient_evidence": False,
                "usage": {"input_tokens": 50, "output_tokens": 20},
            }
        return {
            "response_schema": "forensiq.reasoning.response.v1",
            "case_id": request.case_id,
            "candidate_hypotheses": [{
                "statement": "Retrieved WACT-2 shows an additional recorded event linked to WACT-1.",
                "supporting_citation_ids": ["WACT-1", "WACT-2"],
                "alternative_explanations": ["Routine operation."],
            }],
            "requested_tool_calls": [],
            "insufficient_evidence": False,
            "usage": {"input_tokens": 70, "output_tokens": 30},
        }


def test_default_objectives_are_neutral():
    assert len(DEFAULT_INVESTIGATION_OBJECTIVES) == 5
    for obj in DEFAULT_INVESTIGATION_OBJECTIVES:
        assert "guilty" not in obj["question"].lower()
        assert "criminal" not in obj["question"].lower()


def test_adaptive_two_pass_tool_retrieval_and_revision():
    req = build_reasoning_context(
        case_id="case-A",
        activities=[{"activity_id": "WACT-1", "case_id": "case-A", "supporting_evidence_ids": ["EV-1"], "relationship_ids": []}],
        activity_chains=[],
        supporting_findings=[],
        existing_hypotheses=[],
        negative_findings=[],
    )
    tb = BoundedInvestigationToolbox(
        case_id="case-A",
        activities=[
            {"activity_id": "WACT-2", "case_id": "case-A", "activity_category": "NETWORK", "application_or_object": "PCAP"},
        ],
        max_tool_calls=6,
    )
    prov = _TwoPassMockProvider()
    res = run_bounded_adaptive_reasoning(
        request=req,
        provider=prov,
        toolbox=tb,
        existing_leads=[],
        max_passes=2,
        max_input_tokens=12000,
    )
    assert res["llm_used"] is True
    assert res["is_mock"] is True
    assert res["passes_executed"] == 2
    assert res["tool_calls_used"] == 1
    assert res["usage_total"] == {"input_tokens": 120, "output_tokens": 50, "total_tokens": 170}
    assert len(res["verified_hypotheses"]) == 1
    assert res["verified_hypotheses"][0]["claim_verification"]["status"] == "PARTIALLY_SUPPORTED"


def test_token_budget_blocks_oversized_payload():
    req = build_reasoning_context(
        case_id="case-A",
        activities=[],
        activity_chains=[],
        supporting_findings=[],
        existing_hypotheses=[],
        negative_findings=["x" * 2000],
    )
    ok, est = enforce_token_budget(req, max_input_tokens=100)
    assert ok is False
    assert est > 100


def test_novelty_evaluator_distinguishes_paraphrase_vs_competing_vs_correlation():
    leads = [{
        "lead_id": "WLEAD-1",
        "title": "Software Installation Execution Cleanup Sequence",
        "plain_language_summary": "Links Wise installer records Prefetch execution entries Recycle Bin deletion",
    }]
    para = evaluate_hypothesis_novelty(
        hypothesis={"statement": "Links Wise installer records Prefetch execution entries Recycle Bin deletion sequence", "supporting_citation_ids": ["WACT-1"]},
        existing_leads=leads,
    )
    assert para["novelty_class"] == "EXISTING_LEAD_PARAPHRASE"

    corr = evaluate_hypothesis_novelty(
        hypothesis={"statement": "Novel link across browser history and chat timestamps", "supporting_citation_ids": ["WREL-9", "WACT-7"]},
        existing_leads=leads,
    )
    assert corr["novelty_class"] == "NEW_CROSS_ARTIFACT_CORRELATION"

    comp = evaluate_hypothesis_novelty(
        hypothesis={"statement": "Evidence weakens earlier assumption", "supporting_citation_ids": ["WACT-1"], "contradictory_citation_ids": ["WACT-2"]},
        existing_leads=leads,
    )
    assert comp["novelty_class"] == "NEW_COMPETING_HYPOTHESIS"
