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

import time
from datetime import datetime, timezone
import asyncio
from app.services.telemetry_broadcaster import telemetry_broadcaster

def _record_agent_telemetry(state: CaseState, agent_name: str, start_time: float, start_iso: str, input_summary: str, output_summary: str, records_count: int, status: str = "COMPLETED", error: str = None, replanning: bool = False, extra_metrics: dict = None):
    end_time = time.time()
    end_iso = datetime.now(timezone.utc).isoformat()
    duration = round(end_time - start_time, 4)
    telemetry_item = {
        "agent_name": agent_name,
        "case_id": state.case_id,
        "start_time": start_iso,
        "completion_time": end_iso,
        "duration_seconds": duration,
        "status": status,
        "input_summary": input_summary,
        "output_summary": output_summary,
        "records_produced": records_count,
        "error": error,
        "replanning_event": replanning
    }
    if extra_metrics:
        telemetry_item.update(extra_metrics)
    state.agent_telemetry.append(telemetry_item)
    state.execution_logs.append(f"[{agent_name}] Status: {status} | Duration: {duration}s | Produced: {records_count} records | {output_summary}")

    # Fire-and-forget telemetry broadcast to live SSE subscribers
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(telemetry_broadcaster.broadcast_event(
                case_id=state.case_id,
                event_data={
                    "event_type": "AGENT_COMPLETED" if status == "COMPLETED" else ("AGENT_FAILED" if status == "FAILED" else "AGENT_EVENT"),
                    "agent_name": agent_name,
                    "case_id": state.case_id,
                    "status": status,
                    "duration_seconds": duration,
                    "start_time": start_iso,
                    "completion_time": end_iso,
                    "input_summary": input_summary,
                    "output_summary": output_summary,
                    "records_produced": records_count,
                    "replanning_event": replanning,
                    "error": error
                }
            ))
    except Exception as e:
        logger.warning(f"Failed to broadcast live telemetry for {agent_name}: {e}")

def _broadcast_agent_start(state: CaseState, agent_name: str, input_summary: str):
    start_iso = datetime.now(timezone.utc).isoformat()
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(telemetry_broadcaster.broadcast_event(
                case_id=state.case_id,
                event_data={
                    "event_type": "AGENT_STARTED",
                    "agent_name": agent_name,
                    "case_id": state.case_id,
                    "status": "RUNNING",
                    "start_time": start_iso,
                    "input_summary": input_summary
                }
            ))
    except Exception as e:
        logger.warning(f"Failed to broadcast agent start for {agent_name}: {e}")


# =========================================================================
# DYNAMIC AGENTIC LOOP NODE DEFINITIONS (PLAN->ACT->OBSERVE->EVALUATE->REPLAN)
# =========================================================================

async def plan_investigation_node(state: CaseState) -> CaseState:
    """PLAN: Analyze objective and decompose initial tasks."""
    _broadcast_agent_start(state, "PlannerAgent", f"Analyzing objective '{state.investigation_goal[:80]}...' across {len(state.evidence_items)} artifacts.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    try:
        state = await PlannerAgent.understand_objective(state)
        state = await PlannerAgent.plan_initial_tasks(state)
        _record_agent_telemetry(
            state=state,
            agent_name="PlannerAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Case objective: '{state.investigation_goal[:80]}...' across {len(state.evidence_items)} evidence items.",
            output_summary=f"Decomposed {len(state.tasks)} initial forensic analysis tasks.",
            records_count=len(state.tasks),
            status="COMPLETED"
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="PlannerAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Case objective: '{state.investigation_goal[:80]}...'",
            output_summary="Failed to formulate initial plan",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def execute_evidence_analysis_node(state: CaseState) -> CaseState:
    """ACT: Execute forensic tools on evidence."""
    _broadcast_agent_start(state, "EvidenceAnalysisAgent", f"Executing forensic tools across {len(state.tasks)} planned tasks.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_findings = len(state.raw_findings)
    try:
        state = await EvidenceAnalysisAgent.execute_tasks(state)
        new_findings = len(state.raw_findings) - init_findings
        _record_agent_telemetry(
            state=state,
            agent_name="EvidenceAnalysisAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Executed forensic task batch ({len(state.tasks)} tasks).",
            output_summary=f"Extracted {new_findings} raw findings from working copy artifacts.",
            records_count=new_findings,
            status="COMPLETED"
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="EvidenceAnalysisAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Executing {len(state.tasks)} tasks.",
            output_summary="Evidence analysis failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def extract_entities_node(state: CaseState) -> CaseState:
    """OBSERVE: Extract and resolve canonical entities."""
    _broadcast_agent_start(state, "EntityExtractionAgent", f"Extracting indicator entities from {len(state.raw_findings)} raw findings.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_nodes = len(state.knowledge_graph_nodes)
    try:
        preloaded_nodes = list(state.knowledge_graph_nodes) if state.knowledge_graph_nodes else []
        state = await EntityExtractionAgent.extract_and_resolve(state)
        # Non-destructive multimodal mode: never discard pre-loaded canonical entities when raw_findings is empty
        if preloaded_nodes and not state.raw_findings:
            seen_ids = {
                str(n.get("id") or n.get("entity_id") or "")
                for n in state.knowledge_graph_nodes
                if isinstance(n, dict)
            }
            for pn in preloaded_nodes:
                pid = str(pn.get("id") or pn.get("entity_id") or "")
                if not pid or pid not in seen_ids:
                    state.knowledge_graph_nodes.append(pn)
                    if pid:
                        seen_ids.add(pid)
        new_nodes = len(state.knowledge_graph_nodes) - init_nodes
        new_audio_mentions = 0
        from app.core.config import settings as _settings
        if _settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED and state.audio_observation_bundles:
            from app.services.audio.observation_schema import AudioObservationBundle
            from app.services.audio.entity_mention_extractor import extract_mentions_from_bundle

            valid_bundles = []
            active_keys = set()
            for raw_bundle in state.audio_observation_bundles:
                try:
                    bundle = AudioObservationBundle.model_validate(raw_bundle)
                except Exception as bundle_err:
                    state.execution_logs.append(f"[EntityExtractionAgent] Skipped invalid audio bundle: {bundle_err}")
                    continue
                if str(bundle.case_id) != str(state.case_id):
                    state.execution_logs.append(
                        f"[EntityExtractionAgent] Skipped cross-case audio bundle '{bundle.analysis_id}'."
                    )
                    continue
                valid_bundles.append(bundle)
                active_keys.add((str(bundle.evidence_id), str(bundle.analysis_id)))

            # Drop stale mentions belonging to previously selected analyses
            state.audio_entity_mentions = [
                m for m in state.audio_entity_mentions
                if isinstance(m, dict)
                and (str(m.get("evidence_id")), str(m.get("audio_analysis_id"))) in active_keys
            ]
            existing_mids = {
                str(m.get("mention_id"))
                for m in state.audio_entity_mentions
                if m.get("mention_id")
            }
            for bundle in valid_bundles:
                mentions = extract_mentions_from_bundle(bundle, existing_mention_ids=existing_mids)
                for m in mentions:
                    state.audio_entity_mentions.append(m.model_dump())
                    existing_mids.add(m.mention_id)
                new_audio_mentions += len(mentions)
        elif not _settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED:
            state.audio_entity_mentions = []

        _record_agent_telemetry(
            state=state,
            agent_name="EntityExtractionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Analyzed {len(state.raw_findings)} raw findings for named indicators.",
            output_summary=(
                f"Identified and canonicalized {new_nodes} entities"
                + (f"; extracted {new_audio_mentions} unverified audio mentions." if new_audio_mentions else ".")
            ),
            records_count=new_nodes + new_audio_mentions,
            status="COMPLETED"
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="EntityExtractionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Input findings: {len(state.raw_findings)}",
            output_summary="Entity extraction failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def reconstruct_timeline_node(state: CaseState) -> CaseState:
    """OBSERVE: Chronologically sequence extracted temporal markers."""
    _broadcast_agent_start(state, "TimelineReconstructionAgent", "Inspecting evidence and dispatched timeline tasks for temporal events.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_events = len(state.timeline_events) + len(state.undated_activity)
    try:
        state = await TimelineReconstructionAgent.reconstruct_timeline(state)
        from app.core.config import settings as _settings
        if _settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED and state.audio_observation_bundles:
            from app.services.audio.observation_schema import AudioObservationBundle
            from app.services.audio.timeline_projection import project_audio_timelines

            valid_bundles = []
            for raw_bundle in state.audio_observation_bundles:
                try:
                    b = AudioObservationBundle.model_validate(raw_bundle)
                except Exception as bundle_err:
                    state.execution_logs.append(f"[TimelineReconstructionAgent] Skipped invalid audio bundle: {bundle_err}")
                    continue
                if str(b.case_id) != str(state.case_id):
                    state.execution_logs.append(
                        f"[TimelineReconstructionAgent] Skipped cross-case audio bundle '{b.analysis_id}'."
                    )
                    continue
                valid_bundles.append(b)

            proj = project_audio_timelines(
                valid_bundles,
                case_id=state.case_id,
                audio_entity_mentions=state.audio_entity_mentions,
                # Metadata-only anchors are NOT trusted server-side; no absolute promotion in graph node yet.
                trusted_recording_anchors=None,
            )
            state.audio_absolute_timeline_events = [e.model_dump() for e in proj.absolute_events]
            state.audio_relative_timelines = [rt.model_dump() for rt in proj.relative_timelines]
        else:
            state.audio_absolute_timeline_events = []
            state.audio_relative_timelines = []

        total_events = len(state.timeline_events) + len(state.undated_activity)
        new_events = total_events - init_events
        has_timeline_task = any(
            getattr(t, "task_type", "") == "TIMELINE_RECONSTRUCTION" or t.tool_name == "TimelineExtractor"
            for t in state.tasks
        )
        status = "COMPLETED" if (total_events > 0 or has_timeline_task) else "SKIPPED"
        _record_agent_telemetry(
            state=state,
            agent_name="TimelineReconstructionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Inspecting evidence items and {sum(1 for t in state.tasks if getattr(t, 'task_type', '') == 'TIMELINE_RECONSTRUCTION')} TIMELINE_RECONSTRUCTION task(s).",
            output_summary=(
                f"Reconstructed {len(state.timeline_events)} dated events and {len(state.undated_activity)} undated shell activities."
                if total_events > 0
                else ("Timeline reconstruction executed; 0 parseable temporal events found." if has_timeline_task else "No temporal timeline tasks dispatched or parseable in active batch (SKIPPED).")
            ),
            records_count=max(new_events, total_events),
            status=status
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="TimelineReconstructionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Inspecting findings for timestamps.",
            output_summary="Timeline reconstruction failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def correlate_findings_node(state: CaseState) -> CaseState:
    """REASON: Connect cross-source relationships into knowledge graph."""
    _broadcast_agent_start(state, "CorrelationAgent", f"Fusing {len(state.knowledge_graph_nodes)} entities across {len(state.raw_findings)} findings.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_edges = len(state.knowledge_graph_edges)
    try:
        state = await CorrelationAgent.correlate(state)
        from app.core.config import settings as _settings
        if _settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED and state.audio_observation_bundles:
            from app.services.audio.observation_schema import AudioObservationBundle
            from app.services.audio.correlation_engine import correlate_audio_with_case_artifacts

            valid_bundles = []
            for raw_bundle in state.audio_observation_bundles:
                try:
                    b = AudioObservationBundle.model_validate(raw_bundle)
                except Exception as bundle_err:
                    state.execution_logs.append(f"[CorrelationAgent] Skipped invalid audio bundle: {bundle_err}")
                    continue
                if str(b.case_id) != str(state.case_id):
                    state.execution_logs.append(
                        f"[CorrelationAgent] Skipped cross-case audio bundle '{b.analysis_id}'."
                    )
                    continue
                valid_bundles.append(b)

            corr_res = correlate_audio_with_case_artifacts(
                case_id=state.case_id,
                bundles=valid_bundles,
                audio_entity_mentions=state.audio_entity_mentions,
                audio_absolute_timeline_events=state.audio_absolute_timeline_events,
                existing_entities=state.knowledge_graph_nodes,
                existing_timeline_events=state.timeline_events,
                evidence_items=state.evidence_items,
            )
            state.audio_candidate_correlations = [c.model_dump() for c in corr_res.candidate_correlations]
        else:
            state.audio_candidate_correlations = []

        new_edges = len(state.knowledge_graph_edges) - init_edges
        _record_agent_telemetry(
            state=state,
            agent_name="CorrelationAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Correlating {len(state.knowledge_graph_nodes)} entities across {len(state.raw_findings)} findings.",
            output_summary=f"Discovered {new_edges} relational connections and graph edges.",
            records_count=new_edges,
            status="COMPLETED"
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="CorrelationAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Correlating entities",
            output_summary="Correlation failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def detect_anomalies_node(state: CaseState) -> CaseState:
    """EVALUATE: Identify evidence gaps and contradictions."""
    _broadcast_agent_start(state, "AnomalyDetectionAgent", f"Detecting temporal/evidential anomalies across {len(state.knowledge_graph_edges)} edges.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_contradictions = len(state.evidence_contradictions)
    try:
        state = await AnomalyDetectionAgent.detect_anomalies(state)
        state.iteration_count += 1

        contradictions_count = len(state.evidence_contradictions) - init_contradictions
        anomalies_count = len(state.detected_anomalies)
        gaps_count = len(state.evidence_gaps)

        # Assess if additional investigative cycle is justified
        unprocessed_text = any(
            len(f.get("content", {}).get("extracted_text", "")) > 20
            for f in state.raw_findings
            if f.get("finding_type") in ("OCR_TEXT", "TEXT")
        )
        has_timeline_task = any(t.tool_name == "TimelineExtractor" for t in state.tasks)

        # Dynamic replanning trigger
        replanning = False
        if unprocessed_text and not has_timeline_task and state.iteration_count < state.max_iterations:
            state.needs_additional_investigation = True
            replanning = True
            log_msg = f"[Dynamic Loop] Replanning triggered: Evidence gaps justify iteration {state.iteration_count + 1}."
            state.execution_logs.append(log_msg)
            out_summary = (
                f"Detected {anomalies_count} forensic anomalies, {gaps_count} evidence gaps, and "
                f"{contradictions_count} contradictions. Triggered replanning loop (Iteration {state.iteration_count + 1})."
            )
        else:
            state.needs_additional_investigation = False
            state.execution_logs.append("[Dynamic Loop] Evidence evaluation sufficient. Proceeding to lead generation.")
            out_summary = (
                f"Detected {anomalies_count} forensic anomalies, {gaps_count} evidence gaps, and "
                f"{contradictions_count} contradictions. Evidence evaluation complete."
            )

        is_win = (state.case_profile == "WINDOWS_SCHARDT_004")
        produced_count = anomalies_count if is_win else contradictions_count
        _record_agent_telemetry(
            state=state,
            agent_name="AnomalyDetectionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Evaluated {len(state.knowledge_graph_edges)} relationships and {len(state.raw_findings)} findings.",
            output_summary=out_summary,
            records_count=produced_count,
            status="COMPLETED",
            replanning=replanning,
            extra_metrics={
                "anomalies_count": anomalies_count,
                "gaps_count": gaps_count,
                "contradictions_count": contradictions_count,
                "records_produced_meaning": "detected_anomalies" if is_win else "evidence_contradictions",
            },
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="AnomalyDetectionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Anomaly scanning",
            output_summary="Anomaly detection failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def replan_investigation_node(state: CaseState) -> CaseState:
    """REPLAN: Generate follow-up targeted tasks for unaddressed evidence."""
    _broadcast_agent_start(state, "PlannerAgent", f"Replanning cycle requested for unanalyzed artifacts (Iteration {state.iteration_count}).")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    from app.tools.registry import tool_registry, TaskStep
    logger.info(f"[Planner Agent] Dynamic replanning follow-up tasks for iteration {state.iteration_count}.")

    timeline_tools = tool_registry.find_by_capability("timeline_extraction")
    existing_keys = set((t.tool_name, t.evidence_id) for t in state.tasks)
    init_task_count = len(state.tasks)
    task_counter = init_task_count + 1

    # Do NOT schedule text TimelineExtractor tasks onto binary Windows artifacts
    if state.case_profile == "WINDOWS_SCHARDT_004":
        new_tasks = 0
        state.execution_logs.append("[Planner Agent] Windows profile replanning: no unanalyzed text timeline artifacts added.")
    else:
        for tool in timeline_tools:
            for ev in state.evidence_items:
                key = (tool.name, ev.get("id"))
                if key not in existing_keys:
                    existing_keys.add(key)
                    state.tasks.append(TaskStep(
                        task_id=f"TASK-{task_counter:03d}",
                        task_type="TIMELINE_RECONSTRUCTION",
                        tool_name=tool.name,
                        objective=f"Extract chronological events from '{ev.get('file_name', 'evidence')}'",
                        evidence_id=ev.get("id"),
                        file_name=ev.get("file_name")
                    ))
                    task_counter += 1
        new_tasks = len(state.tasks) - init_task_count
        state.execution_logs.append(f"[Planner Agent] Formulated follow-up iteration tasks.")
    _record_agent_telemetry(
        state=state,
        agent_name="PlannerAgent",
        start_time=start_t,
        start_iso=start_iso,
        input_summary=f"Replanning cycle requested for unanalyzed artifacts.",
        output_summary=f"Formulated {new_tasks} follow-up extraction tasks.",
        records_count=new_tasks,
        status="COMPLETED",
        replanning=True
    )
    return state

async def generate_leads_node(state: CaseState) -> CaseState:
    """VERIFY & LEAD GENERATION: Produce evidence-backed hypotheses."""
    _broadcast_agent_start(state, "LeadGenerationAgent", f"Synthesizing candidate investigative leads across graph and anomalies.")
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    init_leads = len(state.proposed_leads)
    try:
        state = await LeadGenerationAgent.generate_leads(state)
        from app.core.config import settings as _settings
        if _settings.AUDIO_INVESTIGATION_INTEGRATION_ENABLED and state.audio_candidate_correlations:
            from app.services.audio.lead_generator import generate_audio_candidate_leads
            from app.services.audio.observation_schema import AudioObservationBundle

            active_keys = set()
            for raw_b in state.audio_observation_bundles:
                try:
                    b = AudioObservationBundle.model_validate(raw_b)
                    if str(b.case_id) == str(state.case_id):
                        active_keys.add((str(b.evidence_id), str(b.analysis_id)))
                except Exception:
                    continue

            lead_res = generate_audio_candidate_leads(
                case_id=state.case_id,
                candidate_correlations=state.audio_candidate_correlations,
                active_analysis_keys=active_keys if active_keys else None,
            )
            state.audio_candidate_leads = [ld.model_dump() for ld in lead_res.candidate_leads]
        else:
            state.audio_candidate_leads = []

        new_leads = len(state.proposed_leads) - init_leads
        _record_agent_telemetry(
            state=state,
            agent_name="LeadGenerationAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Synthesizing {len(state.knowledge_graph_nodes)} entities, {len(state.knowledge_graph_edges)} relationships, and {len(state.evidence_contradictions)} anomalies.",
            output_summary=f"Formulated {new_leads} candidate investigative leads with confidence scoring.",
            records_count=new_leads,
            status="COMPLETED"
        )
    except Exception as e:
        _record_agent_telemetry(
            state=state,
            agent_name="LeadGenerationAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Lead synthesis",
            output_summary="Lead generation failure",
            records_count=0,
            status="FAILED",
            error=str(e)
        )
        raise e
    return state

async def reconstruct_activities_node(state: CaseState) -> CaseState:
    """Milestone 3: Deterministic Windows activity-chain & hypothesis reconstruction (Case 003 untouched)."""
    if state.case_profile != "WINDOWS_SCHARDT_004":
        return state
    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    try:
        from app.evidence.windows_activity_reconstruction import build_activity_reconstruction_bundle
        bundle = state.parsed_windows_bundle or {}
        if bundle.get("activity_reconstruction_inputs"):
            res = build_activity_reconstruction_bundle(
                case_id=state.case_id,
                **bundle["activity_reconstruction_inputs"],
            )
            state.reconstructed_activities = res["activities"]
            state.activity_chains = res["activity_chains"]
            state.investigative_hypotheses = res["hypotheses"]
            # Preserve any existing leads; do NOT silently overwrite or duplicate
            existing_ids = {l.get("lead_id") for l in (state.proposed_leads or []) if isinstance(l, dict)}
            for new_lead in res.get("leads", []):
                if new_lead.get("lead_id") not in existing_ids:
                    state.proposed_leads.append(new_lead)
                    existing_ids.add(new_lead.get("lead_id"))
            _record_agent_telemetry(
                state=state,
                agent_name="ActivityReconstructionAgent",
                start_time=start_t,
                start_iso=start_iso,
                input_summary=f"Deterministic reconstruction across Case {state.case_number}.",
                output_summary=(
                    f"Reconstructed {res['activities_count']} activities, {res['chains_count']} chains, "
                    f"{res['supporting_findings_count']} supporting findings, {res['leads_count']} actionable leads."
                ),
                records_count=res["activities_count"],
                status="COMPLETED",
            )
    except Exception as exc:
        _record_agent_telemetry(
            state=state,
            agent_name="ActivityReconstructionAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Activity reconstruction",
            output_summary="Failed to reconstruct activities",
            records_count=0,
            status="FAILED",
            error=str(exc),
        )
        raise exc
    return state


async def investigation_reasoning_node(state: CaseState) -> CaseState:
    """Milestone 4B.1: Optional gated reasoning + claim-verification node (disabled by default)."""
    if state.case_profile != "WINDOWS_SCHARDT_004":
        return state
    from app.core.config import settings
    from app.services.gemini_provider import is_external_processing_authorized
    from app.services.goal_driven_reasoning import run_bounded_adaptive_reasoning
    from app.services.investigation_tools import BoundedInvestigationToolbox
    from app.services.llm_reasoning import build_reasoning_context

    bundle = state.parsed_windows_bundle or {}
    mock_provider = bundle.get("_mock_reasoning_provider")
    if mock_provider is None:
        authorized, reason = is_external_processing_authorized(
            case_id=state.case_id,
            llm_enabled=settings.LLM_ENABLED,
            external_approved=settings.EXTERNAL_EVIDENCE_PROCESSING_APPROVED,
        )
        if not authorized:
            state.llm_used = False
            state.execution_logs.append(f"[InvestigationReasoningAgent] Skipped ({reason}); retaining deterministic output.")
            return state
        return state

    start_t = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    reviewed_req = bundle.get("_reviewed_reasoning_request")
    req = reviewed_req if reviewed_req is not None else build_reasoning_context(
        case_id=state.case_id,
        activities=state.reconstructed_activities,
        activity_chains=state.activity_chains,
        supporting_findings=[],
        existing_hypotheses=state.investigative_hypotheses,
        negative_findings=[],
    )
    toolbox = BoundedInvestigationToolbox(
        case_id=state.case_id,
        activities=state.reconstructed_activities,
        relationships=state.knowledge_graph_edges,
        timeline_events=state.timeline_events,
        max_tool_calls=6,
    )
    res = run_bounded_adaptive_reasoning(
        request=req,
        provider=mock_provider,
        toolbox=toolbox,
        existing_leads=state.proposed_leads,
        max_passes=2,
        max_input_tokens=settings.LLM_MAX_INPUT_TOKENS,
        timeout_seconds=settings.LLM_TIMEOUT_SECONDS,
    )
    if res["llm_used"]:
        state.llm_used = True
        for hdict in res["verified_hypotheses"]:
            state.investigative_hypotheses.append({**hdict, "source": "LLM_CANDIDATE"})
        _record_agent_telemetry(
            state=state,
            agent_name="InvestigationReasoningAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary=f"Adaptive reasoning ({res['provider_kind']}, passes={res['passes_executed']}, tools={res['tool_calls_used']}).",
            output_summary=f"Accepted {len(res['verified_hypotheses'])} verified candidate hypothesis(es).",
            records_count=len(res["verified_hypotheses"]),
            status="COMPLETED",
            extra_metrics={
                "provider_kind": res["provider_kind"],
                "is_mock": res["is_mock"],
                "passes_executed": res["passes_executed"],
                "tool_calls_used": res["tool_calls_used"],
                "usage": res.get("usage_total"),
            },
        )
    else:
        state.llm_used = False
        _record_agent_telemetry(
            state=state,
            agent_name="InvestigationReasoningAgent",
            start_time=start_t,
            start_iso=start_iso,
            input_summary="Adaptive reasoning fallback triggered.",
            output_summary=f"Fallback ({res['fallback_reason']}); deterministic state preserved.",
            records_count=0,
            status="COMPLETED",
        )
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
        "actor": "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        "details": {
            "leads_count": len(state.proposed_leads),
            "iterations": state.iteration_count
        }
    })
    state.audit_events.append({
        "event_type": "HUMAN_REVIEW_FLAGGED",
        "actor": "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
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
    builder.add_node("reconstruct_activities", reconstruct_activities_node)
    builder.add_node("investigation_reasoning", investigation_reasoning_node)
    builder.add_node("prepare_human_review", prepare_human_review_node)

    # Set Entry Point
    builder.set_entry_point("plan_investigation")

    # Workflow Edges: PLAN -> ACT -> OBSERVE (Entities -> Timeline) -> REASON (Correlate) -> EVALUATE (Anomalies)
    builder.add_edge("plan_investigation", "execute_evidence_analysis")
    builder.add_edge("execute_evidence_analysis", "extract_entities")
    builder.add_edge("extract_entities", "reconstruct_timeline")
    builder.add_edge("reconstruct_timeline", "correlate_findings")
    builder.add_edge("correlate_findings", "detect_anomalies")

    # Dynamic Evaluation Edge: REPLAN or RECONSTRUCT_ACTIVITIES -> LEADS
    builder.add_conditional_edges(
        "detect_anomalies",
        should_continue,
        {
            "replan_investigation": "replan_investigation",
            "generate_leads": "reconstruct_activities",
        }
    )

    builder.add_edge("replan_investigation", "execute_evidence_analysis")
    builder.add_edge("reconstruct_activities", "investigation_reasoning")
    builder.add_edge("investigation_reasoning", "generate_leads")
    builder.add_edge("generate_leads", "prepare_human_review")
    builder.add_edge("prepare_human_review", END)

    compiled = builder.compile()
    logger.info("Compiled genuine LangGraph Multi-Agent Investigation StateGraph.")
    return compiled

investigation_graph = build_investigation_graph()


def build_multimodal_audio_subgraph():
    """
    M8C.7F — Dedicated non-destructive LangGraph subgraph for persisted audio
    investigation. Reuses the exact validated node functions without invoking
    planner, raw tool execution, canonical graph rebuild, or any LLM/ML model.
    """
    if not HAS_LANGGRAPH:
        raise RuntimeError("LangGraph is required for multimodal audio subgraph orchestration.")

    builder = StateGraph(CaseState)
    builder.add_node("extract_entities", extract_entities_node)
    builder.add_node("reconstruct_timeline", reconstruct_timeline_node)
    builder.add_node("correlate_findings", correlate_findings_node)
    builder.add_node("generate_leads", generate_leads_node)

    builder.set_entry_point("extract_entities")
    builder.add_edge("extract_entities", "reconstruct_timeline")
    builder.add_edge("reconstruct_timeline", "correlate_findings")
    builder.add_edge("correlate_findings", "generate_leads")
    builder.add_edge("generate_leads", END)

    compiled = builder.compile()
    logger.info("Compiled non-destructive Multimodal Audio LangGraph Subgraph.")
    return compiled


multimodal_audio_subgraph = build_multimodal_audio_subgraph()
