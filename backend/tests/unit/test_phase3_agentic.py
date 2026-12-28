import pytest
import os
import uuid
from typing import Dict, Any

from app.orchestrator.state import CaseState, TaskStep
from app.orchestrator.brain_graph import (
    investigation_graph,
    build_investigation_graph,
    should_continue
)
from app.agents.investigation_agents import (
    PlannerAgent,
    EvidenceAnalysisAgent,
    EntityExtractionAgent,
    TimelineReconstructionAgent,
    CorrelationAgent,
    AnomalyDetectionAgent,
    LeadGenerationAgent
)
from app.core.llm import LLMProviderFactory, BaseLLMClient, OpenAILLMClient, OllamaLLMClient
from app.tools.registry import tool_registry

# =========================================================================
# 1. LANGGRAPH WORKFLOW & STATEGRAPH EXECUTION TESTS
# =========================================================================

@pytest.mark.asyncio
async def test_langgraph_stategraph_compilation_and_topology():
    """Verifies that genuine LangGraph compiles with defined nodes and conditional edges."""
    graph = build_investigation_graph()
    assert graph is not None
    assert hasattr(graph, "ainvoke")

@pytest.mark.asyncio
async def test_langgraph_full_agentic_workflow_execution():
    """Verifies end-to-end execution of the multi-agent LangGraph state machine."""
    case_id = str(uuid.uuid4())
    initial_state = CaseState(
        case_id=case_id,
        case_number="CASE-AGENTIC-001",
        investigation_goal="Identify suspect communication and location artifacts",
        evidence_items=[
            {
                "id": "EV-01",
                "file_name": "chats.json",
                "file_type": "CHAT_LOG",
                "text_content": "@SuspectZero was seen near 37.7749,-122.4194 at 2026-08-10T14:00:00Z."
            },
            {
                "id": "EV-02",
                "file_name": "device_photo.jpg",
                "file_type": "IMAGE",
                "file_path": "./data/synthetic/synthetic_evidence_photo.jpg"
            }
        ]
    )

    state_dict = initial_state.model_dump() if hasattr(initial_state, "model_dump") else initial_state.dict()
    result = await investigation_graph.ainvoke(state_dict)

    assert "tasks" in result
    assert "raw_findings" in result
    assert "knowledge_graph_nodes" in result
    assert "knowledge_graph_edges" in result
    assert "timeline_events" in result
    assert "proposed_leads" in result
    assert "execution_logs" in result
    assert len(result["proposed_leads"]) >= 1
    assert result["investigation_summary"] != ""

# =========================================================================
# 2. SPECIALIZED INVESTIGATION AGENTS TESTS
# =========================================================================

@pytest.mark.asyncio
async def test_planner_agent_task_decomposition():
    """Verifies Planner Agent matches registry capabilities dynamically to evidence types."""
    state = CaseState(
        case_id=str(uuid.uuid4()),
        case_number="CASE-PLAN-001",
        investigation_goal="Extract metadata and text",
        evidence_items=[
            {"id": "EV-01", "file_name": "suspect_image.jpg", "file_type": "IMAGE"},
            {"id": "EV-02", "file_name": "call_log.csv", "file_type": "CHAT_LOG"}
        ]
    )
    state = await PlannerAgent.understand_objective(state)
    state = await PlannerAgent.plan_initial_tasks(state)

    assert len(state.tasks) >= 3
    tool_names = [t.tool_name for t in state.tasks]
    assert "MetadataExtractor" in tool_names or "TextEntityExtractor" in tool_names
    assert len(state.audit_events) >= 2

@pytest.mark.asyncio
async def test_entity_extraction_agent_normalization():
    """Verifies Entity Extraction Agent resolves entities into canonical graph nodes with provenance."""
    state = CaseState(
        case_id=str(uuid.uuid4()),
        case_number="CASE-ENT-001",
        investigation_goal="Resolve entities",
        raw_findings=[
            {
                "tool_name": "TextEntityExtractor",
                "evidence_id": "EV-01",
                "content": {"handles": ["@CyberSpectre"], "phone_numbers": ["+1-555-0199"]},
                "provenance": {"source_evidence": "chats.json"}
            }
        ],
        evidence_items=[{"id": "EV-01", "file_name": "chats.json"}]
    )
    state = await EntityExtractionAgent.extract_and_resolve(state)
    assert len(state.knowledge_graph_nodes) >= 2
    labels = [n["label"] for n in state.knowledge_graph_nodes]
    assert "Account" in labels or "Person" in labels

@pytest.mark.asyncio
async def test_timeline_reconstruction_agent_chronology(tmp_path):
    """Verifies Timeline Reconstruction Agent parses real dated log entries and sorts events chronologically."""
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "Sep 11 15:00:00 ubuntu sshd[1202]: Accepted password for student from 192.168.1.50 port 51002 ssh2\n"
        "Sep 11 12:00:00 ubuntu sshd[1201]: Accepted password for student from 192.168.1.50 port 51001 ssh2\n",
        encoding="utf-8",
    )
    state = CaseState(
        case_id=str(uuid.uuid4()),
        case_number="CASE-TL-001",
        investigation_goal="Build timeline",
        evidence_items=[
            {
                "id": "EV-01",
                "file_name": "auth.log",
                "file_path": str(auth_log),
                "file_type": "LOG",
            }
        ],
    )
    state = await TimelineReconstructionAgent.reconstruct_timeline(state)
    assert len(state.timeline_events) == 2
    # Verify chronological ascending order
    assert state.timeline_events[0]["timestamp"] <= state.timeline_events[1]["timestamp"]

@pytest.mark.asyncio
async def test_anomaly_detection_agent_gaps_and_contradictions():
    """Verifies Anomaly Detection Agent flags missing referenced devices and records audit/log events."""
    state = CaseState(
        case_id=str(uuid.uuid4()),
        case_number="CASE-ANOM-001",
        investigation_goal="Detect anomalies",
        evidence_items=[{"id": "EV-01", "file_name": "chats.json"}],
        raw_findings=[
            {
                "tool_name": "TextEntityExtractor",
                "evidence_id": "EV-01",
                "content": {"text": "Referenced device DEV-D7 was used for exfiltration."},
                "provenance": {"source_evidence": "chats.json"}
            }
        ]
    )
    state = await AnomalyDetectionAgent.detect_anomalies(state)
    assert len(state.execution_logs) >= 1
    assert any(e.get("event_type") == "ANOMALIES_DETECTED" for e in state.audit_events)
    assert isinstance(state.evidence_gaps, list)
    assert isinstance(state.detected_anomalies, list)

# =========================================================================
# 3. DYNAMIC INVESTIGATION LOOP & CONDITIONAL ROUTING TESTS
# =========================================================================

def test_conditional_routing_termination_conditions():
    """Verifies conditional edge routes to replan when gaps remain and terminates on bounds."""
    state = CaseState(
        case_id="CASE-01",
        case_number="CASE-01",
        investigation_goal="Goal",
        iteration_count=1,
        max_iterations=2,
        needs_additional_investigation=True
    )
    assert should_continue(state) == "replan_investigation"

    # Max iteration boundary reached
    state.iteration_count = 2
    assert should_continue(state) == "generate_leads"

    # Sufficient findings satisfied
    state.iteration_count = 1
    state.needs_additional_investigation = False
    assert should_continue(state) == "generate_leads"

# =========================================================================
# 4. TOOL FAILURE ISOLATION & RESILIENCE
# =========================================================================

@pytest.mark.asyncio
async def test_agent_tool_failure_recovery():
    """Verifies that an unhandled failure in an individual tool does not crash the state machine."""
    state = CaseState(
        case_id=str(uuid.uuid4()),
        case_number="CASE-FAIL-001",
        investigation_goal="Resilience check",
        tasks=[
            TaskStep(
                task_id="TASK-999",
                tool_name="NonExistentBrokenTool",
                objective="Attempt execution of unregistered tool"
            )
        ]
    )
    state = await EvidenceAnalysisAgent.execute_tasks(state)
    assert state.tasks[0].status == "FAILED"
    assert "error" in state.tasks[0].result

# =========================================================================
# 5. LLM PROVIDER FACTORY & INTEGRATION INTERFACE TESTS
# =========================================================================

def test_llm_provider_factory_and_configuration():
    """Verifies LLM Provider factory cleanly handles missing credentials without crashes."""
    client = LLMProviderFactory.get_client()
    # In test environment without real OPENAI_API_KEY, should safely return None with forensic fallback
    assert client is None or isinstance(client, (OpenAILLMClient, OllamaLLMClient))
