import React, { useState, useEffect } from 'react';
import {
  Cpu,
  CheckCircle2,
  Clock,
  Terminal,
  ShieldAlert,
  ArrowRight,
  AlertCircle,
  Hourglass,
  Layers,
  Activity,
  RotateCw
} from 'lucide-react';

export default function AgentActivity({ isOrchestrating, orchestratorResults, onOpenLogsModal }) {
  const [activeFilter, setActiveFilter] = useState('ALL');

  if (!isOrchestrating && !orchestratorResults) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 shadow-md text-center text-slate-500 text-xs font-mono space-y-2">
        <Cpu className="w-8 h-8 text-slate-600 mx-auto" />
        <p className="font-bold text-slate-400">Agent Activity & LangGraph Orchestration Workspace</p>
        <p className="text-[11px] text-slate-600 font-sans">
          Ready for execution. Click 'RUN INVESTIGATION' to invoke the genuine LangGraph Multi-Agent StateGraph.
        </p>
      </div>
    );
  }

  const tasks = orchestratorResults?.tasks || [];
  const logs = orchestratorResults?.execution_logs || [];
  const runInfo = orchestratorResults?.investigation_run || {};

  const completedCount = tasks.filter((t) => t.status === 'COMPLETED').length;
  const failedCount = tasks.filter((t) => t.status === 'FAILED').length;
  const pendingCount = tasks.filter((t) => t.status === 'PENDING').length;

  const filteredTasks = tasks.filter((t) => {
    if (activeFilter === 'ALL') return true;
    return (t.status || 'COMPLETED').toUpperCase() === activeFilter;
  });

  const getStatusBadge = (status) => {
    const s = (status || 'COMPLETED').toUpperCase();
    switch (s) {
      case 'COMPLETED':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1 font-bold">
            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
            COMPLETED
          </span>
        );
      case 'FAILED':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1 font-bold">
            <AlertCircle className="w-3 h-3 text-rose-400" />
            FAILED
          </span>
        );
      case 'PENDING':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-800 flex items-center gap-1 font-bold">
            <Hourglass className="w-3 h-3 text-amber-400" />
            PENDING
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-slate-900 text-slate-300 border border-slate-700">
            {s}
          </span>
        );
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Cpu className={`w-5 h-5 ${isOrchestrating ? 'text-cyan-400 animate-spin' : 'text-emerald-400'}`} />
            LangGraph Multi-Agent Activity & Tool Orchestration ({tasks.length} Tasks)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Real-time execution of LangGraph state machine agents: Planner, Evidence Analysis, Entity Extraction, Timeline, Correlation, Anomaly, and Lead Generation.
          </p>
        </div>

        {logs.length > 0 && (
          <button
            onClick={onOpenLogsModal}
            className="flex items-center space-x-1.5 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-3 py-1.5 rounded-lg transition shrink-0"
          >
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span>Execution Logs ({logs.length})</span>
          </button>
        )}
      </div>

      {/* Progress & Run State Banner */}
      {isOrchestrating ? (
        <div className="bg-cyan-950/40 border border-cyan-800/60 rounded-xl p-4 flex items-center space-x-4">
          <div className="w-5 h-5 rounded-full border-2 border-cyan-400 border-t-transparent animate-spin shrink-0" />
          <div className="space-y-1">
            <h4 className="text-xs font-bold font-mono text-cyan-300">LANGGRAPH STATEGRAPH ITERATION IN PROGRESS</h4>
            <p className="text-[11px] text-cyan-400/80 font-mono">
              Planner Agent ➔ Evidence Analysis Agent ➔ Entity Extraction ➔ Timeline Reconstruction ➔ Correlation ➔ Anomaly Evaluation...
            </p>
          </div>
        </div>
      ) : (
        runInfo.status && (
          <div className="bg-emerald-950/40 border border-emerald-800/60 rounded-xl p-4 flex flex-col md:flex-row items-start md:items-center justify-between gap-3">
            <div className="flex items-center space-x-3">
              <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
              <div>
                <h4 className="text-xs font-bold font-mono text-emerald-300">INVESTIGATION RUN COMPLETED (STATEGRAPH BOUND REACHED)</h4>
                <p className="text-[11px] text-slate-400 mt-0.5">{runInfo.summary || 'All planned investigation tasks executed and validated against evidence items.'}</p>
              </div>
            </div>
            <div className="text-right text-[11px] font-mono text-slate-500 shrink-0">
              Run ID: <span className="text-slate-300 font-bold">{runInfo.id ? runInfo.id.slice(0, 8) : 'ACTIVE'}</span>
            </div>
          </div>
        )
      )}

      {/* Task Metrics & Status Filter */}
      {tasks.length > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono text-xs">
          <button
            onClick={() => setActiveFilter('ALL')}
            className={`p-3 rounded-lg border text-left transition ${
              activeFilter === 'ALL'
                ? 'bg-slate-850 border-cyan-500 shadow-md shadow-cyan-500/10'
                : 'bg-slate-950 border-slate-800 hover:border-slate-700'
            }`}
          >
            <span className="text-[10px] text-slate-500 uppercase block">Total Planned Tasks</span>
            <span className="text-lg font-bold text-slate-100">{tasks.length}</span>
          </button>

          <button
            onClick={() => setActiveFilter('COMPLETED')}
            className={`p-3 rounded-lg border text-left transition ${
              activeFilter === 'COMPLETED'
                ? 'bg-emerald-950/80 border-emerald-500 shadow-md shadow-emerald-500/10'
                : 'bg-slate-950 border-slate-800 hover:border-slate-700'
            }`}
          >
            <span className="text-[10px] text-emerald-400 uppercase block">Completed</span>
            <span className="text-lg font-bold text-emerald-300">{completedCount}</span>
          </button>

          <button
            onClick={() => setActiveFilter('FAILED')}
            className={`p-3 rounded-lg border text-left transition ${
              activeFilter === 'FAILED'
                ? 'bg-rose-950/80 border-rose-500 shadow-md shadow-rose-500/10'
                : 'bg-slate-950 border-slate-800 hover:border-slate-700'
            }`}
          >
            <span className="text-[10px] text-rose-400 uppercase block">Failed / Errors</span>
            <span className="text-lg font-bold text-rose-300">{failedCount}</span>
          </button>

          <button
            onClick={() => setActiveFilter('PENDING')}
            className={`p-3 rounded-lg border text-left transition ${
              activeFilter === 'PENDING'
                ? 'bg-amber-950/80 border-amber-500 shadow-md shadow-amber-500/10'
                : 'bg-slate-950 border-slate-800 hover:border-slate-700'
            }`}
          >
            <span className="text-[10px] text-amber-400 uppercase block">Pending</span>
            <span className="text-lg font-bold text-amber-300">{pendingCount}</span>
          </button>
        </div>
      )}

      {/* Task Execution Cards */}
      {tasks.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400 uppercase">
            <span>Tasks Decomposed & Executed ({filteredTasks.length})</span>
            {activeFilter !== 'ALL' && (
              <span className="text-cyan-400 font-bold">Filtered: {activeFilter}</span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 font-mono text-xs">
            {filteredTasks.map((t, idx) => (
              <div key={idx} className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-2.5 hover:border-slate-700 transition">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-cyan-400">{t.tool_name}</span>
                  {getStatusBadge(t.status)}
                </div>

                <p className="text-slate-300 font-sans text-xs leading-relaxed line-clamp-2">
                  {t.objective}
                </p>

                {t.file_name && (
                  <div className="text-[10px] text-slate-400 bg-slate-900 px-2 py-1 rounded border border-slate-800 truncate">
                    Artifact: <span className="text-emerald-400 font-bold">{t.file_name}</span>
                  </div>
                )}

                {t.result && (
                  <div className="pt-2 border-t border-slate-900 text-[10px] text-slate-500 flex justify-between items-center">
                    <span>Findings: <strong className="text-slate-300">{t.result.findings_extracted ?? 0}</strong></span>
                    <span>
                      Duration:{' '}
                      <strong className="text-slate-300">
                        {t.result.execution_time_ms ? `${t.result.execution_time_ms.toFixed(1)}ms` : 'N/A'}
                      </strong>
                    </span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
