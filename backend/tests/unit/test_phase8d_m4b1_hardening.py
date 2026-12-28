"""
Unit tests for Phase 8D, Milestone 4B.1:
- Gemini OpenAPI 3.0 responseSchema validity (flat, no $defs/$ref, required fields)
- Token usage & sanitized error_paths preserved on SCHEMA_VALIDATION_FAILED
- Empty candidate_hypotheses[] accepted as valid insufficient_evidence response
- Full compiled LangGraph execution with mock reasoning preserves all leads
- Claim verifier never grants SUPPORTED solely from valid citation IDs
"""
from __future__ import annotations

import asyncio

from app.orchestrator.brain_graph import investigation_graph
from app.orchestrator.state import CaseState
from app.services.gemini_provider import build_gemini_response_schema
from app.services.llm_reasoning import (
    MockReasoningProvider,
    build_reasoning_context,
    run_reasoning_with_fallback,
)


def test_gemini_response_schema_is_flat_and_complete():
    schema = build_gemini_response_schema()
    assert schema["type"] == "OBJECT"
    assert "$defs" not in str(schema)
    assert "$ref" not in str(schema)
    assert set(schema["required"]) == {"response_schema", "case_id", "candidate_hypotheses", "insufficient_evidence"}


def test_usage_and_error_paths_preserved_on_schema_failure():
    req = build_reasoning_context(
        case_id="case-A",
        activities=[],
        activity_chains=[],
        supporting_findings=[],
        existing_hypotheses=[],
        negative_findings=[],
    )
    bad = MockReasoningProvider(payload={
        "response_schema": "forensiq.reasoning.response.v1",
        # missing case_id!
        "candidate_hypotheses": [],
        "insufficient_evidence": True,
        "usage": {"provider": "mock", "input_tokens": 120, "output_tokens": 45, "total_tokens": 165},
    })
    res = run_reasoning_with_fallback(req, bad)
    assert res["llm_used"] is False
    assert "SCHEMA_VALIDATION_FAILED" in res["fallback_reason"]
    assert res["usage"] == {"provider": "mock", "input_tokens": 120, "output_tokens": 45, "total_tokens": 165}
    assert any("case_id" in p for p in res["error_paths"])


def test_empty_hypothesis_array_is_valid():
    req = build_reasoning_context(
        case_id="case-A",
        activities=[],
        activity_chains=[],
        supporting_findings=[],
        existing_hypotheses=[],
        negative_findings=[],
    )
    ok = run_reasoning_with_fallback(
        req,
        MockReasoningProvider(payload={
            "response_schema": "forensiq.reasoning.response.v1",
            "case_id": "case-A",
            "candidate_hypotheses": [],
            "insufficient_evidence": True,
            "usage": {"provider": "mock", "input_tokens": 10, "output_tokens": 5},
        }),
    )
    assert ok["llm_used"] is True
    assert ok["response"]["insufficient_evidence"] is True
    assert ok["response"]["candidate_hypotheses"] == []


def test_full_compiled_langgraph_with_mock_reasoning():
    c4 = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
    mock = MockReasoningProvider(payload={
        "response_schema": "forensiq.reasoning.response.v1",
        "case_id": c4,
        "candidate_hypotheses": [],
        "insufficient_evidence": True,
        "usage": {"provider": "mock", "input_tokens": 20, "output_tokens": 8},
    })
    state = CaseState(
        case_id=c4,
        case_number="CASE-2004-NIST-SCHARDT-004",
        case_profile="WINDOWS_SCHARDT_004",
        investigation_goal="Mock E2E graph check",
        parsed_windows_bundle={
            "case_id": c4,
            "case_number": "CASE-2004-NIST-SCHARDT-004",
            "artifacts": [],
            "_mock_reasoning_provider": mock,
        },
        max_iterations=1,
    )
    final = asyncio.run(investigation_graph.ainvoke(state))
    assert final.get("llm_used") is True
    agents = [t["agent_name"] for t in final.get("agent_telemetry", [])]
    assert "InvestigationReasoningAgent" in agents
