import React from 'react';
import {
  LayoutDashboard,
  Database,
  Cpu,
  Share2,
  Clock,
  Lightbulb,
  FileCheck,
  FolderOpen,
  Sparkles,
  BookOpen,
  Mic
} from 'lucide-react';
import { formatCaseDisplayLabel } from '../utils/investigationExplainer';

export const WORKSTATION_NAV_ITEMS = [
  { id: 'overview', label: 'Investigation Briefing', icon: LayoutDashboard },
  { id: 'story', label: 'Investigation Story', icon: BookOpen },
  { id: 'evidence', label: 'Evidence Vault', icon: Database },
  { id: 'audio', label: 'Audio Forensics', icon: Mic },
  { id: 'agent', label: 'Agent Activity Monitor', icon: Cpu },
  { id: 'graph', label: 'Knowledge Graph', icon: Share2 },
  { id: 'timeline', label: 'Forensic Timeline', icon: Clock },
  { id: 'leads', label: 'Leads & Inquiries', icon: Lightbulb },
  { id: 'anomalies', label: 'Anomalies', icon: Sparkles },
  { id: 'audit', label: 'Audit Trail', icon: FileCheck },
];

export default function WorkstationSidebar({
  activeTab,
  onTabChange,
  cases = [],
  activeCase,
  onSelectCase,
  onActivateCase003,
  onActivateCase004,
  isActivating = false,
  isActivating004 = false
}) {
  const isCase003 = activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003';
  const isCase004 = activeCase?.case_number === 'CASE-2004-NIST-SCHARDT-004';
  const hasAuthorizedCase003 = cases.some((c) => c.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003');
  const hasAuthorizedCase004 = cases.some((c) => c.case_number === 'CASE-2004-NIST-SCHARDT-004');
  const isWindows = activeCase?.case_profile === 'WINDOWS_SCHARDT_004' || isCase004;
  const datasetLabel = isWindows ? 'Windows (SCHARDT)' : isCase003 ? 'Ubuntu ext4' : (activeCase?.case_profile || 'Standard');

  return (
    <aside className="w-64 bg-slate-950 border-r border-slate-800 flex flex-col shrink-0 select-none">
      {/* Case Selector Dropdown & Benchmark Fast-Activators */}
      <div className="p-3.5 border-b border-slate-800 space-y-2.5">
        <div className="flex items-center justify-between">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-semibold flex items-center gap-1.5">
            <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
            Investigation Case
          </span>
          {(isCase003 || isCase004) && (
            <span className={`text-[9px] font-mono px-1.5 py-0.2 rounded border ${
              isCase004
                ? 'text-indigo-300 bg-indigo-950 border-indigo-800'
                : 'text-cyan-300 bg-cyan-950 border-cyan-800'
            }`}>
              {isCase004 ? 'WINDOWS' : 'LINUX'}
            </span>
          )}
        </div>

        <select
          aria-label="Select investigation case"
          value={activeCase?.id || ''}
          onChange={(e) => {
            const found = cases.find((c) => c.id === e.target.value);
            if (found) onSelectCase(found);
          }}
          className="w-full bg-slate-900 border border-slate-700/80 rounded px-2.5 py-1.5 text-[11px] text-slate-200 font-sans focus:outline-none focus:border-cyan-500 truncate"
        >
          {cases.map((c) => (
            <option key={c.id} value={c.id}>
              {formatCaseDisplayLabel(c)}
            </option>
          ))}
        </select>

        {/* Quick-Load Benchmark Actions (shown only when authorized in case list) */}
        {(hasAuthorizedCase003 && onActivateCase003) || (hasAuthorizedCase004 && onActivateCase004) ? (
          <div className="space-y-1.5">
            {hasAuthorizedCase003 && onActivateCase003 && (
              <button
                onClick={onActivateCase003}
                disabled={isActivating || isCase003}
                title="Case 003 – Linux (Ubuntu Benchmark)"
                className={`w-full flex items-center justify-center space-x-1.5 text-[10px] font-sans font-semibold py-1.5 px-2 rounded border transition-colors text-left ${
                  isCase003
                    ? 'bg-slate-900 text-cyan-300 border-cyan-800/70 cursor-default'
                    : 'bg-cyan-950/60 hover:bg-cyan-900 text-cyan-200 border-cyan-700/60 shadow-sm'
                }`}
              >
                <Sparkles className="w-3 h-3 text-cyan-400 shrink-0" />
                <span className="truncate">
                  {isActivating ? 'Activating Case 003...' : 'Case 003 – Linux (Ubuntu Benchmark)'}
                </span>
              </button>
            )}

            {hasAuthorizedCase004 && onActivateCase004 && (
              <button
                onClick={onActivateCase004}
                disabled={isActivating004 || isCase004}
                title="Case 004 – Windows (NIST SCHARDT)"
                className={`w-full flex items-center justify-center space-x-1.5 text-[10px] font-sans font-semibold py-1.5 px-2 rounded border transition-colors text-left ${
                  isCase004
                    ? 'bg-slate-900 text-indigo-200 border-indigo-800/70 cursor-default'
                    : 'bg-indigo-950/60 hover:bg-indigo-900 text-indigo-200 border-indigo-700/60 shadow-sm'
                }`}
              >
                <Sparkles className="w-3 h-3 text-indigo-400 shrink-0" />
                <span className="truncate">
                  {isActivating004 ? 'Activating Case 004...' : 'Case 004 – Windows (NIST SCHARDT)'}
                </span>
              </button>
            )}
          </div>
        ) : null}
      </div>

      {/* Primary Navigation Menu */}
      <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
        <div className="px-2.5 pb-1 text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold">
          Investigation Navigation
        </div>
        {WORKSTATION_NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => onTabChange(item.id)}
              className={`w-full flex items-center space-x-3 px-3 py-2 rounded-md text-xs font-medium transition-all ${
                isActive
                  ? 'bg-slate-900 text-cyan-300 border border-cyan-500/30 shadow-inner'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
              }`}
            >
              <Icon
                className={`w-4 h-4 shrink-0 transition-colors ${
                  isActive ? 'text-cyan-400' : 'text-slate-500 group-hover:text-slate-300'
                }`}
              />
              <span className="truncate tracking-wide font-sans">{item.label}</span>
              {isActive && (
                <div className="ml-auto w-1.5 h-1.5 rounded-full bg-cyan-400 shadow-cyan-400 shadow-sm" />
              )}
            </button>
          );
        })}
      </nav>

      {/* Workspace Footer Context */}
      <div className="p-3 border-t border-slate-900 bg-slate-950/90 text-[10px] font-mono text-slate-500 space-y-1">
        <div className="flex justify-between">
          <span>PLATFORM:</span>
          <span className="text-slate-400">ForensiQ v2.4</span>
        </div>
        <div className="flex justify-between">
          <span>DATASET:</span>
          <span className="text-slate-400">{datasetLabel}</span>
        </div>
        <div className="flex justify-between">
          <span>INTEGRITY:</span>
          <span className="text-emerald-400 font-bold">SHA-256 (100%)</span>
        </div>
      </div>
    </aside>
  );
}
