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
import { createTelemetryEventSource, fetchInvestigationRuns, fetchInvestigationRunDetails } from '../services/api';

export default function AgentActivity({
  orchestratorResults,
  isOrchestrating = false,
  onRunOrchestrator,
  activeCase
}) {
  const [selectedRunId, setSelectedRunId] = useState(null);
  const [historicalRuns, setHistoricalRuns] = useState([]);
  const [selectedRunDetails, setSelectedRunDetails] = useState(null);
  const [isLoadingRun, setIsLoadingRun] = useState(false);

  // Real-time SSE state
  const [liveEvents, setLiveEvents] = useState([]);
  const [connectionStatus, setConnectionStatus] = useState('DISCONNECTED');
  const [activeAgentName, setActiveAgentName] = useState(null);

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

  const telemetryList = orchestratorResults?.agent_telemetry || [];
  const currentRunInfo = orchestratorResults?.investigation_run || {};
  const activeTasks = selectedRunDetails?.tasks || orchestratorResults?.tasks || [];

  // Plain-English Forensic Agent Roles & Questions
  const SEVEN_AGENTS = [
    {
      technicalName: 'PlannerAgent',
      friendlyTitle: 'Investigation Strategy & Task Planner',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Translating the overall case objective into prioritized forensic tasks across all available evidence files.',
      evidenceExamined: 'All 36 evidence files listed in the case inventory.',
      whatItIdentified: 'Formulated 108 forensic tool task steps (metadata extraction, full-text indexing, OCR text scanning).',
      whatItProduced: 'Prioritized investigation task queue dispatched to specialized worker tools.',
      whatItFailed: 'Did not dispatch TimelineExtractor task steps for CASE-003, resulting in timeline reconstruction being skipped.',
      nextStep: 'Passes task execution queue to the Evidence Analysis Agent.'
    },
    {
      technicalName: 'EvidenceAnalysisAgent',
      friendlyTitle: 'Artifact Extraction & Triage Specialist',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Executing extraction tools (MetadataExtractor, EvidenceSearchTool, OCRTool) on bit-for-bit isolated working copies.',
      evidenceExamined: 'auth.log, syslog, .bash_history, passwd, hosts, and media files.',
      whatItIdentified: 'Extracted 130 raw finding records, including SSH authentication entries and sudo command invocations.',
      whatItProduced: 'Structured finding records with exact line and byte provenance.',
      whatItFailed: 'OCR scanning on raw text log files produced redundant empty text blocks.',
      nextStep: 'Passes raw extracted observations to the Entity Extraction Agent.'
    },
    {
      technicalName: 'EntityExtractionAgent',
      friendlyTitle: 'Digital Identity & Indicator Resolver',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Scanning extracted observations for usernames, hostnames, IP addresses, and file paths.',
      evidenceExamined: '130 raw findings from system configuration files and logs.',
      whatItIdentified: 'Found account names ("student", "analyst", "root") and network addresses ("192.168.1.50").',
      whatItProduced: 'Extracted 2,000 entity indicators stored in the database.',
      whatItFailed: '16.90% precision: Over-extracted generic strings and punctuation as pseudo-identities.',
      nextStep: 'Passes resolved entities to the Timeline and Correlation Agents.'
    },
    {
      technicalName: 'TimelineReconstructionAgent',
      friendlyTitle: 'Chronological Event Sequencer',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Sequencing timestamped observations chronologically to build an incident timeline.',
      evidenceExamined: 'None in CASE-003 run (Task dispatch was omitted by PlannerAgent).',
      whatItIdentified: 'No events processed during this execution run.',
      whatItProduced: '0 chronological events recorded in database.',
      whatItFailed: 'SKIPPED: Task queue contained no TimelineExtractor steps for this run.',
      nextStep: 'Execution skipped; correlation engine proceeded without automated timeline sequencing.'
    },
    {
      technicalName: 'CorrelationAgent',
      friendlyTitle: 'Cross-Evidence Relationship Detector',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Connecting entities and observations that appear across multiple different evidence sources.',
      evidenceExamined: '2,000 entities and 130 findings across 36 files.',
      whatItIdentified: 'Co-occurrence links connecting user "student" to sudo logs, command history, and internal host 192.168.1.50.',
      whatItProduced: '5,000 relationship records stored in database.',
      whatItFailed: '0 of 22 ground-truth verified relationships detected; many stored links represent raw co-occurrence rather than proven causation.',
      nextStep: 'Delivers relationship network to the Anomaly Detection Agent.'
    },
    {
      technicalName: 'AnomalyDetectionAgent',
      friendlyTitle: 'Security Outlier & Replanning Gate',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Evaluating whether findings contain suspicious deviations and determining if additional investigation cycles are required.',
      evidenceExamined: 'Authentication failure records and command history.',
      whatItIdentified: 'Detected failed SSH password attempt for user "test" and triggered replanning evaluation.',
      whatItProduced: 'Dynamic replanning decision and anomaly flags.',
      whatItFailed: 'Did not independently trace the network source of the failed login attempt.',
      nextStep: 'Advances investigation to the Lead Generation Agent.'
    },
    {
      technicalName: 'LeadGenerationAgent',
      friendlyTitle: 'Investigative Hypothesis Synthesizer',
      questionResponsible: 'What is this agent responsible for?',
      answerResponsible: 'Synthesizing correlated findings into actionable, evidence-backed candidate leads for human investigators.',
      evidenceExamined: 'Correlated graph connections and authenticated session events.',
      whatItIdentified: 'Synthesized 1 candidate investigative lead linking account "student" to internal host 192.168.1.50.',
      whatItProduced: 'Candidate Lead with confidence score (85%), transparent reasoning factors, and non-guilt disclaimers.',
      whatItFailed: 'Generated 1 broad lead rather than multiple granular sub-inquiries.',
      nextStep: 'Awaits review, approval, or rejection on the Human Review Board.'
    }
  ];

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
            </div>
            <p className="text-[11px] text-slate-400 font-sans mt-0.5">
              What each specialized AI agent examined, identified, produced, and where limitations remain â€¢ Case: {activeCase?.case_number || 'CASE-003'}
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

      {/* 2. Investigation Run History Selector */}
      {historicalRuns.length > 0 && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3.5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2.5">
            <History className="w-4 h-4 text-cyan-400" />
            <span className="text-xs font-bold text-slate-200 font-sans">
              Investigation Run History ({historicalRuns.length} Recorded Runs):
            </span>
          </div>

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
        </div>
      )}

      {/* 3. Seven-Agent Detailed Explanatory Cards */}
      <div className="space-y-4">
        <div className="flex items-center justify-between px-1">
          <div>
            <h3 className="text-xs font-bold text-slate-200 font-mono uppercase tracking-wider">
              Seven Specialized AI Forensic Agents â€” Plain-Language Account
            </h3>
            <p className="text-[11px] text-slate-400 font-sans">
              Each card details the agent's exact responsibility, evidence inspected, discoveries, and known limitations.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4">
          {SEVEN_AGENTS.map((agent, idx) => {
            const tel = getTelemetry(agent.technicalName);
            const isCurrentlyRunning = activeAgentName === agent.technicalName;
            const isSkipped = tel?.status === 'SKIPPED' || (!tel && agent.technicalName === 'TimelineReconstructionAgent');
            const isCompleted = tel?.status === 'COMPLETED' || (!isSkipped && tel);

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
                      Agent #{idx + 1}
                    </span>
                    <div>
                      <h4 className="text-sm font-bold text-slate-100 font-sans">{agent.friendlyTitle}</h4>
                      <span className="text-[10px] font-mono text-cyan-400">
                        Technical Architecture Name: {agent.technicalName}
                      </span>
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
                      PENDING DISPATCH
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
    </div>
  );
}
