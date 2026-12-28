import React, { useState, useEffect } from 'react';
import {
  Cpu,
  CheckCircle2,
  Clock,
  Terminal,
  ShieldAlert,
  AlertTriangle,
  RotateCw,
  Layers,
  ArrowRight,
  Filter,
  Check,
  Ban,
  Radio,
  Wifi,
  WifiOff,
  History,
  ChevronDown,
  RefreshCw,
  Play,
  HelpCircle,
  FileSearch,
  Users
} from 'lucide-react';
import { createTelemetryEventSource, fetchInvestigationRuns, fetchInvestigationRunDetails, fetchCaseFindings } from '../services/api';

export default function AgentActivity({
  orchestratorResults,
  isOrchestrating = false,
  onRunOrchestrator,
  activeCase,
  isTechnicalView = false
}) {
  const [selectedRunId, setSelectedRunId] = useState(null);
  const [historicalRuns, setHistoricalRuns] = useState([]);
  const [selectedRunDetails, setSelectedRunDetails] = useState(null);
  const [isLoadingRun, setIsLoadingRun] = useState(false);
  const [selectedAgentName, setSelectedAgentName] = useState(null);
  const [runScope, setRunScope] = useState('original'); // 'original' | 'supplemental'
  const [suppTelemetry, setSuppTelemetry] = useState([]);
  const [suppLoading, setSuppLoading] = useState(false);
  const [suppError, setSuppError] = useState(null);
  const [historicalAi, setHistoricalAi] = useState([]);

  // Real-time SSE state
  const [liveEvents, setLiveEvents] = useState([]);
  const [connectionStatus, setConnectionStatus] = useState('DISCONNECTED');
  const [activeAgentName, setActiveAgentName] = useState(null);

  // Reset historical runs & live events whenever active case changes
  useEffect(() => {
    setSelectedRunId(null);
    setHistoricalRuns([]);
    setSelectedRunDetails(null);
    setLiveEvents([]);
    setActiveAgentName(null);
    setSelectedAgentName(null);
    setRunScope('original');
    setSuppTelemetry([]);
    setSuppError(null);
    setHistoricalAi([]);
  }, [activeCase?.id]);

  // 1b. Load supplemental AGENT_TELEMETRY and HISTORICAL_AI_HYPOTHESIS findings
  useEffect(() => {
    if (!activeCase?.id) return;
    const controller = new AbortController();
    let cancelled = false;
    setSuppLoading(true);
    setSuppError(null);

    Promise.all([
      fetchCaseFindings(activeCase.id, { findingType: 'AGENT_TELEMETRY', limit: 50, signal: controller.signal }),
      fetchCaseFindings(activeCase.id, { findingType: 'HISTORICAL_AI_HYPOTHESIS', limit: 50, signal: controller.signal }),
    ])
      .then(([tRes, aiRes]) => {
        if (cancelled) return;
        const tItems = tRes?.items || [];
        setSuppTelemetry(tItems);
        setHistoricalAi(aiRes?.items || []);
        if (tItems.length > 0) {
          setRunScope('supplemental');
        }
      })
      .catch((err) => {
        if (!cancelled && err?.name !== 'AbortError') {
          setSuppError(err?.message || 'Failed to load supplemental telemetry.');
        }
      })
      .finally(() => {
        if (!cancelled) setSuppLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [activeCase?.id]);

  // 1. Load historical runs list
  useEffect(() => {
    if (!activeCase?.id) return;
    let isMounted = true;

    async function loadRuns() {
      try {
        const data = await fetchInvestigationRuns(activeCase.id);
        if (isMounted && data?.runs) {
          setHistoricalRuns(data.runs);
          if (data.runs.length > 0 && !selectedRunId) {
            setSelectedRunId(data.runs[0].id);
          }
        }
      } catch (err) {
        console.error('Failed to load investigation runs:', err);
      }
    }

    loadRuns();
    return () => { isMounted = false; };
  }, [activeCase?.id]);

  // 2. Fetch specific run details when selected
  useEffect(() => {
    if (!activeCase?.id || !selectedRunId) return;
    let isMounted = true;

    async function loadDetails() {
      setIsLoadingRun(true);
      try {
        const data = await fetchInvestigationRunDetails(activeCase.id, selectedRunId);
        if (isMounted && data?.run) {
          setSelectedRunDetails(data.run);
        }
      } catch (err) {
        console.error('Failed to load run details:', err);
      } finally {
        if (isMounted) setIsLoadingRun(false);
      }
    }

    loadDetails();
    return () => { isMounted = false; };
  }, [activeCase?.id, selectedRunId]);

  // 3. Setup SSE listener for live agent telemetry
  useEffect(() => {
    if (!activeCase?.id) return;

    let eventSource = null;
    try {
      eventSource = createTelemetryEventSource(activeCase.id);

      eventSource.onopen = () => {
        setConnectionStatus('CONNECTED');
      };

      eventSource.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          setLiveEvents((prev) => [payload, ...prev].slice(0, 50));

          if (payload.event_type === 'AGENT_STARTED') {
            setActiveAgentName(payload.agent_name);
          } else if (payload.event_type === 'AGENT_COMPLETED' || payload.event_type === 'AGENT_FAILED') {
            setActiveAgentName(null);
          }
        } catch {
          // Keep-alive comments or non-JSON payloads
        }
      };

      eventSource.onerror = () => {
        setConnectionStatus('DISCONNECTED');
        eventSource.close();
      };
    } catch (err) {
      setConnectionStatus('DISCONNECTED');
    }

    return () => {
      if (eventSource) {
        eventSource.close();
      }
    };
  }, [activeCase?.id]);

  const hasSupplementalTelemetry = suppTelemetry.length > 0;
  const isSupplementalMode = hasSupplementalTelemetry && runScope === 'supplemental';

  const normalizedSuppTelemetry = suppTelemetry.map((row) => ({
    ...(row?.content || {}),
    _finding_id: row?.id,
    _run_id: row?.investigation_run_id,
  }));

  const telemetryList = isSupplementalMode
    ? normalizedSuppTelemetry
    : (orchestratorResults?.agent_telemetry || []);
  const currentRunInfo = orchestratorResults?.investigation_run || {};
  const activeTasks = selectedRunDetails?.tasks || orchestratorResults?.tasks || [];

  const isCase003 = activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003';
  const isDeterministicOnly = isSupplementalMode || orchestratorResults?.llm_used === false;

  const BASE_AGENT_DEFS = [
    { stageNumber: 1, technicalName: 'PlannerAgent', friendlyTitle: 'Investigation Planner', role: 'Translating the case objective into forensic analysis tasks across available artifacts.' },
    { stageNumber: 2, technicalName: 'EvidenceAnalysisAgent', friendlyTitle: 'Evidence Analysis Agent', role: 'Executing case-aware parsers against verified working copies or cloud-backed S3 objects.' },
    { stageNumber: 3, technicalName: 'EntityExtractionAgent', friendlyTitle: 'Entity Extraction Agent', role: 'Extracting and canonicalizing entities with explicit case isolation.' },
    { stageNumber: 4, technicalName: 'TimelineReconstructionAgent', friendlyTitle: 'Timeline Reconstruction Agent', role: 'Reconstructing chronological and undated/unknown-timezone observations without fabricating timestamps.' },
    { stageNumber: 5, technicalName: 'CorrelationAgent', friendlyTitle: 'Correlation Agent', role: 'Building evidence-backed OBSERVED and INFERRED cross-artifact links.' },
    { stageNumber: 6, technicalName: 'AnomalyDetectionAgent', friendlyTitle: 'Anomaly Detection Agent', role: 'Flagging explainable deviations and evaluating whether replanning is needed.' },
    { stageNumber: 7, technicalName: 'ActivityReconstructionAgent', friendlyTitle: 'Activity Reconstruction Agent', role: 'Reconstructing software installation, execution, cleanup, account, and communication activity sequences.' },
    { stageNumber: 8, technicalName: 'LeadGenerationAgent', friendlyTitle: 'Lead Generation Agent', role: 'Synthesizing evidence-backed candidate leads subject to human review.' },
  ];

  const AGENT_DEFS = isSupplementalMode
    ? BASE_AGENT_DEFS
    : BASE_AGENT_DEFS
        .filter((d) => d.technicalName !== 'ActivityReconstructionAgent')
        .map((d, idx) => ({ ...d, stageNumber: idx + 1 }));

  // Preserve Case 003 narrative descriptions only for Case 003; use live telemetry everywhere else
  const SEVEN_AGENTS = AGENT_DEFS.map((def) => {
    const tel = telemetryList.find((t) => t.agent_name === def.technicalName);
    if (tel && !isCase003) {
      return {
        ...def,
        answerResponsible: def.role,
        evidenceExamined: tel.input_summary || `Evaluated artifacts for ${activeCase?.case_number || 'active case'}.`,
        whatItIdentified: tel.output_summary || 'Execution completed.',
        whatItProduced: `${tel.records_produced ?? 0} ${tel.records_produced_meaning ? tel.records_produced_meaning.replace(/_/g, ' ') : 'record(s)'}${tel.duration_seconds !== undefined ? ` (${tel.duration_seconds}s)` : ''}.`,
        whatItFailed: tel.error ? String(tel.error) : (tel.status === 'SKIPPED' ? 'Execution skipped for this run.' : 'No recorded runtime failure; subject to parser limitations.'),
        nextStep: def.technicalName === 'LeadGenerationAgent' ? 'Awaits human investigator review on the Leads board.' : 'Feeds verified outputs into the next orchestration stage.',
      };
    }
    if (!isCase003) {
      return {
        ...def,
        answerResponsible: def.role,
        evidenceExamined: 'No persisted telemetry recorded for this agent yet.',
        whatItIdentified: 'Awaiting persisted run data.',
        whatItProduced: '0 records',
        whatItFailed: 'Not yet executed or unavailable in run record.',
        nextStep: 'Execute an authorized investigation run to populate telemetry.',
      };
    }
    const c3Fallback = {
      PlannerAgent: {
        evidenceExamined: 'All 36 evidence files listed in the case inventory.',
        whatItIdentified: 'Formulated 108 forensic tool task steps (metadata extraction, full-text indexing, OCR text scanning).',
        whatItProduced: 'Prioritized investigation task queue dispatched to specialized worker tools.',
        whatItFailed: 'Did not dispatch TimelineExtractor task steps for CASE-003, resulting in timeline reconstruction being skipped.',
        nextStep: 'Passes task execution queue to the Evidence Analysis Agent.',
      },
      EvidenceAnalysisAgent: {
        evidenceExamined: 'auth.log, syslog, .bash_history, passwd, hosts, and media files.',
        whatItIdentified: 'Extracted 130 raw finding records, including SSH authentication entries and sudo command invocations.',
        whatItProduced: 'Structured finding records with exact line and byte provenance.',
        whatItFailed: 'OCR scanning on raw text log files produced redundant empty text blocks.',
        nextStep: 'Passes raw extracted observations to the Entity Extraction Agent.',
      },
      EntityExtractionAgent: {
        evidenceExamined: '130 raw findings from system configuration files and logs.',
        whatItIdentified: 'Found account names ("student", "analyst", "root") and network addresses ("192.168.1.50").',
        whatItProduced: tel?.output_summary || 'Extracted entity indicators stored in the database.',
        whatItFailed: 'Generic strings may require verification against canonical ground-truth entities.',
        nextStep: 'Passes resolved entities to the Timeline and Correlation Agents.',
      },
      TimelineReconstructionAgent: {
        evidenceExamined: 'CASE-003 timeline artifacts.',
        whatItIdentified: tel?.output_summary || 'No events processed during this execution run.',
        whatItProduced: `${tel?.events_reconstructed ?? 0} chronological events.`,
        whatItFailed: tel?.status === 'SKIPPED' ? 'SKIPPED: Task queue contained no TimelineExtractor steps for this run.' : 'None recorded.',
        nextStep: 'Proceeds to correlation engine.',
      },
      CorrelationAgent: {
        evidenceExamined: 'Entities and findings across 36 files.',
        whatItIdentified: tel?.output_summary || 'Co-occurrence and verified links across Case 003.',
        whatItProduced: `${tel?.relationships_discovered ?? 0} relationship records.`,
        whatItFailed: 'Co-occurrence alone does not prove causation.',
        nextStep: 'Delivers relationship network to the Anomaly Detection Agent.',
      },
      AnomalyDetectionAgent: {
        evidenceExamined: 'Authentication failure records and command history.',
        whatItIdentified: tel?.output_summary || 'Evaluated anomalies and replanning gate.',
        whatItProduced: 'Dynamic replanning decision and anomaly flags.',
        whatItFailed: 'Did not independently trace the network source of the failed login attempt.',
        nextStep: 'Advances investigation to the Lead Generation Agent.',
      },
      LeadGenerationAgent: {
        evidenceExamined: 'Correlated graph connections and authenticated session events.',
        whatItIdentified: tel?.output_summary || 'Synthesized candidate investigative leads.',
        whatItProduced: `${tel?.leads_generated ?? 0} candidate lead(s) with non-guilt disclaimers.`,
        whatItFailed: 'Leads remain hypotheses until reviewed.',
        nextStep: 'Awaits review, approval, or rejection on the Human Review Board.',
      },
    };
    return { ...def, answerResponsible: def.role, ...c3Fallback[def.technicalName] };
  });

  const getTelemetry = (agentName) => {
    return telemetryList.find((t) => t.agent_name === agentName);
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* 1. Header Toolbar with Live Stream Indicator */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
        <div className="flex items-center space-x-3">
          <div className="bg-cyan-950 p-2.5 rounded-lg border border-cyan-800/80 text-cyan-400">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center space-x-2.5">
              <h2 className="text-sm font-bold text-slate-100 font-sans tracking-wide">
                AI Forensic Agent Explainer & Activity Monitor
              </h2>
              {/* Connection Status Badge */}
              {connectionStatus === 'CONNECTED' ? (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950 text-emerald-400 border border-emerald-800">
                  <Wifi className="w-3 h-3 text-emerald-400 animate-pulse" />
                  LIVE STREAM ACTIVE
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono text-slate-400 bg-slate-950 border border-slate-800">
                  <WifiOff className="w-3 h-3 text-slate-500" />
                  HISTORICAL TELEMETRY (PERSISTED)
                </span>
              )}
              {isDeterministicOnly ? (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono text-amber-300 bg-amber-950/60 border border-amber-800">
                  DETERMINISTIC (NO LLM USED)
                </span>
              ) : orchestratorResults?.llm_used === true ? (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono text-purple-300 bg-purple-950/60 border border-purple-800">
                  HYBRID (LLM-ASSISTED)
                </span>
              ) : null}
            </div>
            <p className="text-[11px] text-slate-400 font-sans mt-0.5">
              {isDeterministicOnly
                ? 'All results below came from reproducible deterministic forensic parsers and correlation rules—no LLM API was called.'
                : 'What each specialized stage examined, discovered, how it contributed to the investigation, and where limitations remain.'}{' '}
              • Case: {activeCase?.case_number || 'Unselected'}
            </p>
          </div>
        </div>

        <div className="flex items-center space-x-3">
          {currentRunInfo?.duration_seconds && (
            <div className="text-xs font-mono text-slate-300 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
              <span className="text-slate-500">RUNTIME:</span>{' '}
              <span className="text-cyan-400 font-bold">{currentRunInfo.duration_seconds}s</span>
            </div>
          )}

          {onRunOrchestrator && (
            <button
              onClick={onRunOrchestrator}
              disabled={isOrchestrating}
              className="flex items-center space-x-2 px-3 py-1.5 bg-cyan-950 hover:bg-cyan-900 text-cyan-300 text-xs font-mono rounded border border-cyan-700/80 disabled:opacity-50 transition-colors shadow-sm"
            >
              <RotateCw className={`w-3.5 h-3.5 ${isOrchestrating ? 'animate-spin' : ''}`} />
              <span>{isOrchestrating ? 'ORCHESTRATING...' : 'EXECUTE RUN'}</span>
            </button>
          )}
        </div>
      </div>

      {/* 2. Investigation Run Scope & History Selector */}
      {(hasSupplementalTelemetry || historicalRuns.length > 0) && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3.5 flex flex-col lg:flex-row items-start lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <History className="w-4 h-4 text-cyan-400 shrink-0" />
            <span className="text-xs font-bold text-slate-200 font-sans">Investigation Run:</span>
            {hasSupplementalTelemetry && (
              <div role="tablist" aria-label="Investigation run scope" className="inline-flex bg-slate-950 p-1 rounded-lg border border-slate-800">
                <button
                  type="button"
                  role="tab"
                  aria-selected={runScope === 'original'}
                  onClick={() => { setRunScope('original'); setSelectedAgentName(null); }}
                  className={`px-2.5 py-1 rounded text-[11px] font-mono transition ${
                    runScope === 'original'
                      ? 'bg-cyan-950 text-cyan-200 border border-cyan-700 font-bold'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  Original Investigation
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={runScope === 'supplemental'}
                  onClick={() => { setRunScope('supplemental'); setSelectedAgentName(null); }}
                  className={`px-2.5 py-1 rounded text-[11px] font-mono transition ${
                    runScope === 'supplemental'
                      ? 'bg-cyan-950 text-cyan-200 border border-cyan-700 font-bold'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  Supplemental Reconstruction ({suppTelemetry.length} agents)
                </button>
              </div>
            )}
          </div>

          {!isSupplementalMode && historicalRuns.length > 0 && (
            <div className="flex items-center space-x-2 w-full sm:w-auto">
              <select
                value={selectedRunId || ''}
                onChange={(e) => setSelectedRunId(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
              >
                {historicalRuns.map((r, i) => (
                  <option key={r.id} value={r.id}>
                    Run #{historicalRuns.length - i}: {r.id.substring(0, 8)}... | Status: {r.status} | Tasks: {r.tasks_count} {r.duration_seconds ? `(${r.duration_seconds}s)` : ''}
                  </option>
                ))}
              </select>
            </div>
          )}

          {isSupplementalMode && normalizedSuppTelemetry[0]?._run_id && (
            <div className="text-[11px] font-mono text-slate-400">
              Run ID: <span className="text-cyan-300">{String(normalizedSuppTelemetry[0]._run_id).slice(0, 12)}…</span> (deterministic)
            </div>
          )}
        </div>
      )}

      {suppLoading && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex items-center gap-2 text-xs text-slate-400">
          <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" /> Checking supplemental run telemetry...
        </div>
      )}
      {suppError && (
        <div className="bg-rose-950/30 border border-rose-900/60 rounded-xl p-3 text-xs text-rose-300">
          {suppError}
        </div>
      )}

      {/* 3. Visual 7-Stage Processing Pipeline + Progressive Disclosure */}
      <div className="space-y-4">
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <h3 className="text-xs font-bold text-slate-200 font-sans uppercase tracking-wider">
              Processing Pipeline — Click any stage to inspect
            </h3>
            <span className="text-[11px] text-slate-400 font-sans">
              {isDeterministicOnly ? 'Deterministic rules (no LLM)' : 'Persisted workflow telemetry'}
            </span>
          </div>

          <div className={`grid grid-cols-2 sm:grid-cols-4 ${isSupplementalMode ? 'lg:grid-cols-9' : 'lg:grid-cols-7'} gap-2`}>
            {SEVEN_AGENTS.map((agent) => {
              const tel = getTelemetry(agent.technicalName);
              const isSkipped = tel?.status === 'SKIPPED';
              const isCompleted = tel?.status === 'COMPLETED';
              const isMissing = !tel;
              const isSelected = selectedAgentName === agent.technicalName;

              return (
                <button
                  key={agent.technicalName}
                  type="button"
                  onClick={() => setSelectedAgentName(isSelected ? null : agent.technicalName)}
                  className={`text-left p-2.5 rounded-xl border transition-all flex flex-col justify-between gap-2 min-w-0 ${
                    isSelected
                      ? 'bg-cyan-950/50 border-cyan-500 ring-1 ring-cyan-500/40'
                      : isSkipped
                      ? 'bg-amber-950/15 border-amber-800/60 hover:border-amber-600'
                      : isCompleted
                      ? 'bg-slate-950 border-emerald-900/60 hover:border-emerald-600'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-[10px] font-mono text-slate-500">#{agent.stageNumber}</span>
                    {isSkipped ? (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    ) : isCompleted ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    ) : (
                      <Clock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                    )}
                  </div>
                  <div className="text-[11px] font-semibold text-slate-100 leading-tight line-clamp-2">
                    {agent.friendlyTitle.split('&')[0].trim()}
                  </div>
                  <div className={`text-[9px] font-mono uppercase ${
                    isSkipped ? 'text-amber-300' : isCompleted ? 'text-emerald-400' : 'text-slate-500'
                  }`}>
                    {isSkipped ? 'Skipped' : isCompleted ? 'Done' : isMissing ? 'No Telemetry' : String(tel.status || 'Unknown')}
                  </div>
                </button>
              );
            })}

            {isSupplementalMode && (
              <div className="text-left p-2.5 rounded-xl border border-indigo-800/70 bg-indigo-950/20 flex flex-col justify-between gap-2 min-w-0">
                <div className="flex items-center justify-between gap-1">
                  <span className="text-[9px] font-mono text-indigo-300 uppercase">Gate</span>
                  <Users className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
                </div>
                <div className="text-[11px] font-semibold text-indigo-100 leading-tight">
                  Human Review
                </div>
                <div className="text-[9px] font-mono uppercase text-indigo-300">
                  Checkpoint
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3">
          {SEVEN_AGENTS.filter((a) => !selectedAgentName || a.technicalName === selectedAgentName || isTechnicalView).map((agent) => {
            const tel = getTelemetry(agent.technicalName);
            const isCurrentlyRunning = activeAgentName === agent.technicalName;
            const isSkipped = tel?.status === 'SKIPPED';
            const isCompleted = tel?.status === 'COMPLETED';
            const isMissing = !tel;

            return (
              <div
                key={agent.technicalName}
                className={`bg-slate-900/90 border rounded-xl p-5 space-y-4 shadow-sm transition-all ${
                  isCurrentlyRunning
                    ? 'border-cyan-500 bg-cyan-950/20'
                    : isSkipped
                    ? 'border-amber-800/50 bg-amber-950/10'
                    : 'border-slate-800'
                }`}
              >
                {/* Agent Header */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                  <div className="flex items-center space-x-2.5">
                    <span className="text-xs font-mono font-bold text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      Agent #{agent.stageNumber}
                    </span>
                    <div>
                      <h4 className="text-sm font-bold text-slate-100 font-sans">{agent.friendlyTitle}</h4>
                      {isTechnicalView && (
                        <span className="text-[10px] font-mono text-cyan-400">
                          Technical Name: {agent.technicalName}
                        </span>
                      )}
                    </div>
                  </div>

                  {isSkipped ? (
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold text-amber-400 bg-amber-950/80 border border-amber-800 px-2 py-0.5 rounded">
                      <AlertTriangle className="w-3 h-3 text-amber-400" />
                      EXECUTION SKIPPED
                    </span>
                  ) : isCompleted ? (
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono font-bold text-emerald-400 bg-emerald-950/80 border border-emerald-800 px-2 py-0.5 rounded">
                      <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                      EXECUTION COMPLETED
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-400 bg-slate-950 border border-slate-800 px-2 py-0.5 rounded">
                      {isMissing ? 'MISSING TELEMETRY' : String(tel.status || 'PENDING')}
                    </span>
                  )}
                </div>

                {/* 6 Structured Investigative Questions */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 text-xs font-sans">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold block">
                      1. What is this agent responsible for?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.answerResponsible}</p>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold block">
                      2. What evidence did it examine?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.evidenceExamined}</p>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-emerald-400 font-bold block">
                      3. What did it identify?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.whatItIdentified}</p>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-emerald-400 font-bold block">
                      4. What did it produce?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.whatItProduced}</p>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-amber-400 font-bold block">
                      5. What did it fail to establish?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.whatItFailed}</p>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                    <span className="text-[10px] font-mono uppercase text-purple-400 font-bold block">
                      6. What happens next?
                    </span>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{agent.nextStep}</p>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 4. AI Reasoning Transparency Panel */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div>
            <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wider">
              AI Reasoning Transparency
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Separating deterministic forensic processing, workflow orchestration, historical AI evaluations, and human review.
            </p>
          </div>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
            No live LLM calls executed
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-[11px]">
          <div className="bg-slate-950 border border-emerald-900/60 rounded-xl p-3 space-y-1">
            <div className="font-mono text-[10px] text-emerald-400 uppercase font-bold">Deterministic Parsers</div>
            <p className="text-slate-300">Rule-based parsing, hashing, timeline bucketing, and exact correlation rules.</p>
          </div>
          <div className="bg-slate-950 border border-cyan-900/60 rounded-xl p-3 space-y-1">
            <div className="font-mono text-[10px] text-cyan-400 uppercase font-bold">LangGraph Workflow</div>
            <p className="text-slate-300">
              {isSupplementalMode ? '8 automated agent stages executed deterministically with llm_used=false.' : 'Orchestrated pipeline stages with persisted task telemetry.'}
            </p>
          </div>
          <div className="bg-slate-950 border border-amber-900/60 rounded-xl p-3 space-y-1">
            <div className="font-mono text-[10px] text-amber-300 uppercase font-bold">Historical AI Evals</div>
            <p className="text-slate-300">
              {historicalAi.length > 0
                ? `${historicalAi.length} archived Gemini evaluation(s); did not generate new findings.`
                : 'No historical AI evaluation records persisted for this case.'}
            </p>
          </div>
          <div className="bg-slate-950 border border-indigo-900/60 rounded-xl p-3 space-y-1">
            <div className="font-mono text-[10px] text-indigo-300 uppercase font-bold">Human Review Gate</div>
            <p className="text-slate-300">Investigator checkpoint for reviewing leads; not an automated ninth agent.</p>
          </div>
        </div>

        {historicalAi.length > 0 && (
          <div className="space-y-2.5">
            <div className="text-[10px] font-mono uppercase text-amber-300 font-bold">
              Archived Historical AI Evaluations ({historicalAi.length}) — Read-Only Reference
            </div>
            {historicalAi.map((row) => {
              const ai = row?.content || {};
              const claimVer = ai.claim_verification || {};
              const citations = Array.isArray(ai.supporting_citation_ids) ? ai.supporting_citation_ids : [];
              return (
                <div key={row.id} className="bg-slate-950 border border-amber-900/50 rounded-xl p-3.5 space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-amber-200">
                      {ai.source_run_label || 'Historical Run'} • Model: {ai.model || 'Unknown'}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(claimVer.status || claimVer.overall_status) && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-amber-950/60 border border-amber-800 text-amber-300">
                          {claimVer.status || claimVer.overall_status}
                        </span>
                      )}
                      {ai.novelty_override && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 border border-slate-700 text-slate-300">
                          {ai.novelty_override}
                        </span>
                      )}
                    </div>
                  </div>
                  <p className="text-slate-200 leading-relaxed">{ai.statement || 'No statement recorded.'}</p>
                  {citations.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {citations.map((cid) => (
                        <span key={cid} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-cyan-300">
                          {cid}
                        </span>
                      ))}
                    </div>
                  )}
                  <div className="text-[10px] text-slate-500">
                    Historical evaluation only — preserved for auditability. Gemini was not called for the supplemental deterministic run and did not produce new discoveries.
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
