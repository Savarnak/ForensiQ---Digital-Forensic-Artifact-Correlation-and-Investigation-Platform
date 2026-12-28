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

export const WORKSTATION_NAV_ITEMS = [
  { id: 'overview', label: 'Investigation Briefing', icon: LayoutDashboard },
  { id: 'story', label: 'Investigation Story', icon: BookOpen },
  { id: 'evidence', label: 'Evidence Explainer', icon: Database },
  { id: 'audio', label: 'Audio Forensics', icon: Mic },
  { id: 'agent', label: 'Agent Activity Monitor', icon: Cpu },
  { id: 'graph', label: 'Knowledge Graph', icon: Share2 },
  { id: 'timeline', label: 'Forensic Timeline', icon: Clock },
  { id: 'leads', label: 'Leads & Inquiries', icon: Lightbulb },
  { id: 'audit', label: 'Audit Trail', icon: FileCheck },
];

export default function WorkstationSidebar({
  activeTab,
  onTabChange,
  cases = [],
  activeCase,
  onSelectCase,
  onActivateCase003,
  isActivating = false
}) {
  return (
    <aside className="w-64 bg-slate-950 border-r border-slate-800 flex flex-col shrink-0 select-none">
      {/* Case Selector Dropdown & Benchmark Fast-Activator */}
      <div className="p-3.5 border-b border-slate-800 space-y-2.5">
        <div className="flex items-center justify-between">
          <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-semibold flex items-center gap-1.5">
            <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
            Investigation Case
          </span>
          {activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003' && (
            <span className="text-[9px] font-mono text-cyan-300 bg-cyan-950 px-1.5 py-0.2 rounded border border-cyan-800">
              BENCHMARK
            </span>
          )}
        </div>

        <select
          value={activeCase?.id || ''}
          onChange={(e) => {
            const found = cases.find((c) => c.id === e.target.value);
            if (found) onSelectCase(found);
          }}
          className="w-full bg-slate-900 border border-slate-700/80 rounded px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
        >
          {cases.map((c) => (
            <option key={c.id} value={c.id}>
              {c.case_number}
            </option>
          ))}
        </select>

        {/* Quick-Load Benchmark Case-003 Action */}
        <button
          onClick={onActivateCase003}
          disabled={isActivating || activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003'}
          className={`w-full flex items-center justify-center space-x-1.5 text-[11px] font-mono py-1 px-2 rounded border transition-colors ${
            activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003'
              ? 'bg-slate-900 text-slate-500 border-slate-800 cursor-default'
              : 'bg-cyan-950/70 hover:bg-cyan-900 text-cyan-300 border-cyan-700/60 shadow-sm'
          }`}
        >
          <Sparkles className="w-3 h-3 text-cyan-400" />
          <span>
            {activeCase?.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003'
              ? 'CASE-003 ACTIVE'
              : isActivating
              ? 'ACTIVATING...'
              : 'LOAD CASE-003 BENCHMARK'}
          </span>
        </button>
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
          <span className="text-slate-400">Ubuntu ext4</span>
        </div>
        <div className="flex justify-between">
          <span>INTEGRITY:</span>
          <span className="text-emerald-400 font-bold">SHA-256 (100%)</span>
        </div>
      </div>
    </aside>
  );
}
