from app.orchestrator.state import CaseState
from app.agents.investigation_agents import (
    PlannerAgent,
    EvidenceAnalysisAgent,
    EntityExtractionAgent,
    TimelineReconstructionAgent,
    CorrelationAgent,
    AnomalyDetectionAgent,
    LeadGenerationAgent
)
from app.core.logging import logger

try:
    from langgraph.graph import StateGraph, END
    HAS_LANGGRAPH = True
except ImportError:
    StateGraph = None
    END = None
    HAS_LANGGRAPH = False

# =========================================================================
# DYNAMIC AGENTIC LOOP NODE DEFINITIONS (PLAN->ACT->OBSERVE->EVALUATE->REPLAN)
# =========================================================================

async def plan_investigation_node(state: CaseState) -> CaseState:
    """PLAN: Analyze objective and decompose initial tasks."""
    state = await PlannerAgent.understand_objective(state)
    state = await PlannerAgent.plan_initial_tasks(state)
    return state

async def execute_evidence_analysis_node(state: CaseState) -> CaseState:
    """ACT: Execute forensic tools on evidence."""
    state = await EvidenceAnalysisAgent.execute_tasks(state)
    return state

async def extract_entities_node(state: CaseState) -> CaseState:
    """OBSERVE: Extract and resolve canonical entities."""
    state = await EntityExtractionAgent.extract_and_resolve(state)
    return state

async def reconstruct_timeline_node(state: CaseState) -> CaseState:
    """OBSERVE: Chronologically sequence extracted temporal markers."""
    state = await TimelineReconstructionAgent.reconstruct_timeline(state)
    return state

async def correlate_findings_node(state: CaseState) -> CaseState:
    """REASON: Connect cross-source relationships into knowledge graph."""
    state = await CorrelationAgent.correlate(state)
    return state

async def detect_anomalies_node(state: CaseState) -> CaseState:
    """EVALUATE: Identify evidence gaps and contradictions."""
    state = await AnomalyDetectionAgent.detect_anomalies(state)
    state.iteration_count += 1

    # Assess if additional investigative cycle is justified
    unprocessed_text = any(
        len(f.get("content", {}).get("extracted_text", "")) > 20
        for f in state.raw_findings
        if f.get("finding_type") in ("OCR_TEXT", "TEXT")
    )
    has_timeline_task = any(t.tool_name == "TimelineExtractor" for t in state.tasks)

    # Dynamic replanning trigger
    if unprocessed_text and not has_timeline_task and state.iteration_count < state.max_iterations:
        state.needs_additional_investigation = True
        log_msg = f"[Dynamic Loop] Replanning triggered: Evidence gaps justify iteration {state.iteration_count + 1}."
        state.execution_logs.append(log_msg)
    else:
        state.needs_additional_investigation = False
        state.execution_logs.append("[Dynamic Loop] Evidence evaluation sufficient. Proceeding to lead generation.")
    return state

async def replan_investigation_node(state: CaseState) -> CaseState:
    """REPLAN: Generate follow-up targeted tasks for unaddressed evidence."""
    from app.tools.registry import tool_registry, TaskStep
    logger.info(f"[Planner Agent] Dynamic replanning follow-up tasks for iteration {state.iteration_count}.")

    timeline_tools = tool_registry.find_by_capability("timeline_extraction")
    existing_keys = set((t.tool_name, t.evidence_id) for t in state.tasks)
    task_counter = len(state.tasks) + 1

    for tool in timeline_tools:
        for ev in state.evidence_items:
            key = (tool.name, ev.get("id"))
            if key not in existing_keys:
                existing_keys.add(key)
                state.tasks.append(TaskStep(
                    task_id=f"TASK-{task_counter:03d}",
                    tool_name=tool.name,
                    objective=f"Extract chronological events from '{ev.get('file_name', 'evidence')}'",
                    evidence_id=ev.get("id"),
                    file_name=ev.get("file_name")
                ))
                task_counter += 1
    state.execution_logs.append(f"[Planner Agent] Formulated follow-up iteration tasks.")
    return state

async def generate_leads_node(state: CaseState) -> CaseState:
    """VERIFY & LEAD GENERATION: Produce evidence-backed hypotheses."""
    state = await LeadGenerationAgent.generate_leads(state)
    return state

async def prepare_human_review_node(state: CaseState) -> CaseState:
    """COMPLETE: Prepare human-in-the-loop review board summary."""
    summary = (
        f"Investigation run completed for Case {state.case_number}. "
        f"Generated {len(state.proposed_leads)} candidate leads, "
        f"{len(state.knowledge_graph_nodes)} graph nodes, and "
        f"{len(state.timeline_events)} timeline events for investigator review."
    )
    state.investigation_summary = summary
    state.execution_logs.append(f"[Orchestrator] {summary}")
    state.audit_events.append({
        "event_type": "HUMAN_REVIEW_PREPARED",
        "actor": "ARGUS_LANGGRAPH_ORCHESTRATOR",
        "details": {
            "leads_count": len(state.proposed_leads),
            "iterations": state.iteration_count
        }
    })
    state.audit_events.append({
        "event_type": "HUMAN_REVIEW_FLAGGED",
        "actor": "ARGUS_LANGGRAPH_ORCHESTRATOR",
        "details": {
            "leads_count": len(state.proposed_leads)
        }
    })
    return state

def should_continue(state: CaseState) -> str:
    """Conditional routing edge."""
    if state.needs_additional_investigation and state.iteration_count < state.max_iterations:
        return "replan_investigation"
    return "generate_leads"

# =========================================================================
# STATEGRAPH BUILDER
# =========================================================================

def build_investigation_graph():
    """Compiles the genuine LangGraph StateGraph agentic orchestrator."""
    if not HAS_LANGGRAPH:
        raise RuntimeError("LangGraph is required for Phase 3 genuine agentic orchestration.")

    builder = StateGraph(CaseState)

    # Register Nodes
    builder.add_node("plan_investigation", plan_investigation_node)
    builder.add_node("execute_evidence_analysis", execute_evidence_analysis_node)
    builder.add_node("extract_entities", extract_entities_node)
    builder.add_node("reconstruct_timeline", reconstruct_timeline_node)
    builder.add_node("correlate_findings", correlate_findings_node)
    builder.add_node("detect_anomalies", detect_anomalies_node)
    builder.add_node("replan_investigation", replan_investigation_node)
    builder.add_node("generate_leads", generate_leads_node)
    builder.add_node("prepare_human_review", prepare_human_review_node)

    # Set Entry Point
    builder.set_entry_point("plan_investigation")

    # Workflow Edges: PLAN -> ACT -> OBSERVE (Entities -> Timeline) -> REASON (Correlate) -> EVALUATE (Anomalies)
    builder.add_edge("plan_investigation", "execute_evidence_analysis")
    builder.add_edge("execute_evidence_analysis", "extract_entities")
    builder.add_edge("extract_entities", "reconstruct_timeline")
    builder.add_edge("reconstruct_timeline", "correlate_findings")
    builder.add_edge("correlate_findings", "detect_anomalies")

    # Dynamic Evaluation Edge: REPLAN or VERIFY/LEADS
    builder.add_conditional_edges(
        "detect_anomalies",
        should_continue,
        {
            "replan_investigation": "replan_investigation",
            "generate_leads": "generate_leads"
        }
    )

    builder.add_edge("replan_investigation", "execute_evidence_analysis")
    builder.add_edge("generate_leads", "prepare_human_review")
    builder.add_edge("prepare_human_review", END)

    compiled = builder.compile()
    logger.info("Compiled genuine LangGraph Multi-Agent Investigation StateGraph.")
    return compiled

investigation_graph = build_investigation_graph()
