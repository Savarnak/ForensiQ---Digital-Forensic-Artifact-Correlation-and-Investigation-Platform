import React from 'react';
import {
  MessageSquare,
  Globe,
  FolderOpen,
  Network,
  Cpu,
  HardDrive,
  ArrowRight,
  AlertTriangle,
  Lightbulb,
  BookOpen,
  ChevronDown,
  FileText,
  Sparkles,
  CheckCircle2,
  Database,
  Share2,
  Clock
} from 'lucide-react';
import {
  buildCaseBriefing,
  formatCaseDisplayLabel,
  resolveEvidenceRefs,
  isWindowsCaseRecord
} from '../utils/investigationExplainer';
import {
  computeVisualCategoryStats,
  getLaypersonCaseIntro,
  getSimpleTextPreview
} from '../utils/visualIntelligence';
import SupplementalIntelligencePanel from './SupplementalIntelligencePanel';

const GROUP_ICONS = {
  message: MessageSquare,
  globe: Globe,
  folder: FolderOpen,
  network: Network,
  cpu: Cpu,
  harddrive: HardDrive,
};

export default function InvestigationOverview({
  activeCase,
  evidenceList = [],
  evidenceTotal = 0,
  orchestratorResults,
  auditEvents = [],
  leads = [],
  anomalies = [],
  onNavigateTab,
  onOpenEvidenceGroup,
  onOpenEvidence,
  isTechnicalView = false,
  onToggleTechnicalView
}) {
  if (!activeCase) {
    return (
      <div className="p-8 text-center text-slate-500 font-mono text-xs">
        Select an investigation case from the sidebar to begin.
      </div>
    );
  }

  const isWindowsCase = isWindowsCaseRecord(activeCase, orchestratorResults);
  const briefing = buildCaseBriefing(activeCase, {
    evidenceList,
    evidenceTotal,
    orchestratorResults,
    leads,
    anomalies,
  });
  const m = briefing.metrics;
  const visualCategories = computeVisualCategoryStats(evidenceList);
  const displayLabel = formatCaseDisplayLabel(activeCase);
  const laypersonIntro = getLaypersonCaseIntro(activeCase, m);

  const topLeads = leads.slice(0, 3);
  const topAnomalies = anomalies.slice(0, 3);

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* 1. 5-Second Headline Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 sm:p-6 shadow-lg relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-5 relative">
          <div className="space-y-2.5 max-w-3xl min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-sans font-semibold border ${
                isWindowsCase
                  ? 'bg-indigo-950/80 text-indigo-200 border-indigo-800'
                  : 'bg-cyan-950/80 text-cyan-200 border-cyan-800'
              }`}>
                {isWindowsCase ? 'Windows Computer' : 'Linux Computer'}
              </span>
              <span className="text-[11px] font-sans text-slate-400">
                {orchestratorResults?.llm_used === false ? 'Rule-based analysis' : 'Persisted case results'}
              </span>
              {isTechnicalView && (
                <span className="text-[10px] font-mono text-slate-400 bg-slate-950 border border-slate-800 px-2 py-0.5 rounded break-all">
                  {activeCase.case_number} • {activeCase.id}
                </span>
              )}
            </div>

            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight break-words">
              {displayLabel}
            </h1>

            <p className="text-sm text-slate-300 font-sans leading-relaxed">
              {isTechnicalView ? briefing.investigationObjective : laypersonIntro}
            </p>
          </div>

          <div className="flex flex-wrap sm:flex-col gap-2 shrink-0">
            <button
              onClick={() => onNavigateTab('story')}
              className="flex items-center justify-center gap-2 px-4 py-2 bg-cyan-950 hover:bg-cyan-900 text-cyan-200 text-xs font-sans font-semibold rounded-lg border border-cyan-700 transition-colors"
            >
              <BookOpen className="w-4 h-4 text-cyan-400" />
              <span>View Investigation Journey</span>
            </button>
            <button
              onClick={() => onNavigateTab('leads')}
              className="flex items-center justify-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-sans font-medium rounded-lg border border-slate-700 transition-colors"
            >
              <Lightbulb className="w-4 h-4 text-amber-400" />
              <span>What to Investigate Next ({m.leadsCount})</span>
            </button>
          </div>
        </div>
      </div>

      {/* 2. Clickable Visual Evidence Categories ("What information was available?") */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between gap-2 px-0.5">
          <h2 className="text-sm font-bold text-slate-100 font-sans">
            What information was available?
          </h2>
          <span className="text-[11px] text-slate-400 font-sans">
            {m.totalEvidence} items • Click a group to inspect
          </span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          {visualCategories.map((cat) => {
            const Icon = GROUP_ICONS[cat.iconKey] || FileText;
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => (onOpenEvidenceGroup ? onOpenEvidenceGroup(cat.id) : onNavigateTab('evidence'))}
                title={`View ${cat.label} in Evidence Vault`}
                className={`text-left p-3.5 rounded-xl border transition-all flex flex-col justify-between gap-2 min-w-0 ${cat.accent}`}
              >
                <div className="flex items-center justify-between gap-2 w-full">
                  <span className={`p-2 rounded-lg border ${cat.iconBg}`}>
                    <Icon className="w-4 h-4" />
                  </span>
                  <span className="text-lg font-bold font-mono text-slate-100">
                    {cat.count}
                  </span>
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-bold text-slate-100 leading-snug">
                    {cat.label}
                  </div>
                  <p className="text-[10px] text-slate-300/80 mt-0.5 leading-snug line-clamp-2">
                    {cat.shortDesc}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 3. 30-Second Visual Discoveries ("What did ForensiQ find?") */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Left: Compact Visual Next Steps / Leads */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-3.5 min-w-0">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div className="flex items-center gap-2 min-w-0">
              <Lightbulb className="w-4 h-4 text-amber-400 shrink-0" />
              <h2 className="text-sm font-bold text-slate-100 font-sans truncate">
                {isTechnicalView ? `Investigative Leads (${m.leadsCount})` : `What to investigate next (${m.leadsCount})`}
              </h2>
            </div>
            <button onClick={() => onNavigateTab('leads')} className="text-[11px] font-sans text-cyan-400 hover:text-cyan-300 shrink-0 flex items-center gap-1">
              View all <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          {topLeads.length === 0 ? (
            <p className="text-xs text-slate-400 py-4 text-center">No follow-up items recorded for this case.</p>
          ) : (
            <div className="space-y-3">
              {topLeads.map((l) => {
                const refs = resolveEvidenceRefs(l.supporting_evidence_ids || l.supporting_evidence || [], evidenceList);
                const firstAction =
                  (Array.isArray(l.recommended_next_action) && l.recommended_next_action[0]) ||
                  (Array.isArray(l.next_recommended_actions) && l.next_recommended_actions[0]) ||
                  'Review linked records.';
                return (
                  <div key={l.id || l.lead_id} className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2.5 min-w-0">
                    <div className="text-xs font-bold text-slate-100 leading-snug break-words">
                      {isTechnicalView ? l.title : getSimpleTextPreview(l.title, 1)}
                    </div>
                    {/* Compact visual flow: Evidence -> Discovery -> Next step */}
                    <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-sans">
                      <button
                        type="button"
                        onClick={() => refs[0] && onOpenEvidence && onOpenEvidence(refs[0].evidenceId || refs[0].fileName)}
                        className="px-2 py-1 rounded-md bg-slate-900 border border-slate-700 text-emerald-300 hover:border-cyan-500 max-w-[160px] truncate"
                        title={refs.map((r) => r.fileName).join(', ')}
                      >
                        {refs.length > 0 ? `${refs[0].fileName}${refs.length > 1 ? ` +${refs.length - 1}` : ''}` : 'Evidence'}
                      </button>
                      <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                      <span className="px-2 py-1 rounded-md bg-cyan-950/60 border border-cyan-800/70 text-cyan-200 max-w-[180px] truncate">
                        {l.priority || 'MEDIUM'} priority clue
                      </span>
                      <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                      <span className="text-slate-300 truncate max-w-[200px]" title={firstAction}>
                        {getSimpleTextPreview(firstAction, 1)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Compact Unusual Findings / Anomalies */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-3.5 min-w-0">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div className="flex items-center gap-2 min-w-0">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              <h2 className="text-sm font-bold text-slate-100 font-sans truncate">
                {isTechnicalView ? `Detected Anomalies (${m.anomaliesCount})` : `Unusual findings (${m.anomaliesCount})`}
              </h2>
            </div>
            <button onClick={() => onNavigateTab('anomalies')} className="text-[11px] font-sans text-cyan-400 hover:text-cyan-300 shrink-0 flex items-center gap-1">
              View all <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          {topAnomalies.length === 0 ? (
            <div className="py-6 text-center space-y-1.5">
              <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto" />
              <p className="text-xs text-slate-400">No unusual findings recorded for this case.</p>
            </div>
          ) : (
            <div className="space-y-3">
              {topAnomalies.map((a) => {
                const isLimit = String(a.anomaly_category || '').toUpperCase() === 'PARTIAL_PARSER_COVERAGE';
                return (
                  <button
                    key={a.anomaly_id}
                    type="button"
                    onClick={() => onNavigateTab('anomalies')}
                    className={`w-full text-left bg-slate-950 border rounded-xl p-3.5 space-y-1.5 transition-colors min-w-0 ${
                      isLimit
                        ? 'border-orange-900/60 hover:border-orange-600/70'
                        : 'border-slate-800 hover:border-amber-600/70'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-slate-100 break-words">
                        {isTechnicalView ? a.title : getSimpleTextPreview(a.title, 1)}
                      </span>
                      <span className={`text-[10px] font-sans px-2 py-0.5 rounded-full shrink-0 border ${
                        isLimit
                          ? 'bg-orange-950/60 text-orange-300 border-orange-800'
                          : 'bg-amber-950/60 text-amber-300 border-amber-800'
                      }`}>
                        {isLimit ? 'Limit' : 'Unusual'}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed">
                      {isTechnicalView
                        ? (a.plain_english_explanation || a.explanation)
                        : getSimpleTextPreview(a.plain_english_explanation || a.explanation, 2)}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* 4. Compact Navigation Row (Secondary numbers — not overwhelming!) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <button
          onClick={() => onNavigateTab('graph')}
          className="bg-slate-900/80 hover:border-cyan-700 border border-slate-800 rounded-xl p-3.5 text-left flex items-center gap-3 transition-colors"
        >
          <div className="p-2 rounded-lg bg-emerald-950/70 border border-emerald-800/70 text-emerald-400">
            <Share2 className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold text-slate-100 font-mono">{m.totalRelationships}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {isTechnicalView ? 'Relationships' : 'Evidence connections'}
            </div>
          </div>
        </button>

        <button
          onClick={() => onNavigateTab('graph')}
          className="bg-slate-900/80 hover:border-cyan-700 border border-slate-800 rounded-xl p-3.5 text-left flex items-center gap-3 transition-colors"
        >
          <div className="p-2 rounded-lg bg-cyan-950/70 border border-cyan-800/70 text-cyan-400">
            <Sparkles className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold text-slate-100 font-mono">{m.totalEntities}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {isTechnicalView ? 'Entities' : 'Key items found'}
            </div>
          </div>
        </button>

        <button
          onClick={() => onNavigateTab('timeline')}
          className="bg-slate-900/80 hover:border-cyan-700 border border-slate-800 rounded-xl p-3.5 text-left flex items-center gap-3 transition-colors"
        >
          <div className="p-2 rounded-lg bg-amber-950/70 border border-amber-800/70 text-amber-400">
            <Clock className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold text-slate-100 font-mono">{m.totalTimeline}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {m.datedCount} dated • {m.undatedCount} undated
            </div>
          </div>
        </button>

        <button
          onClick={() => onNavigateTab('evidence')}
          className="bg-slate-900/80 hover:border-cyan-700 border border-slate-800 rounded-xl p-3.5 text-left flex items-center gap-3 transition-colors"
        >
          <div className="p-2 rounded-lg bg-slate-800 border border-slate-700 text-slate-300">
            <Database className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold text-slate-100 font-mono">{m.cloudBacked}/{m.totalEvidence}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {m.metadataOnly > 0 ? `${m.metadataOnly} details-only` : 'All verified'}
            </div>
          </div>
        </button>
      </div>

      {/* 5. Progressive Disclosure: Case Background, Scope & Limits */}
      <details
        open={isTechnicalView}
        className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden group"
      >
        <summary className="px-4 py-3 cursor-pointer list-none flex items-center justify-between gap-2 text-xs font-sans font-semibold text-slate-200 hover:bg-slate-900">
          <span>About this dataset, analysis scope &amp; important limits</span>
          <ChevronDown className="w-4 h-4 text-slate-400 transition-transform group-open:rotate-180" />
        </summary>
        <div className="px-4 pb-4 pt-2 border-t border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-sans text-slate-300 leading-relaxed">
          <div className="space-y-2">
            <div>
              <span className="text-[10px] font-mono uppercase text-slate-500 block">Source &amp; Origin</span>
              <p>{briefing.sourceOrigin}</p>
            </div>
            <div>
              <span className="text-[10px] font-mono uppercase text-slate-500 block">Scope of Analysis</span>
              <p>{briefing.scopeOfAnalysis}</p>
            </div>
            {isTechnicalView && (
              <div className="text-[11px] font-mono text-slate-400 pt-1">
                Audit trail loaded: {auditEvents.length} record(s) • Run status: {briefing.runStatus}
              </div>
            )}
          </div>
          <div className="space-y-1.5">
            <span className="text-[10px] font-mono uppercase text-amber-400 block">What to keep in mind</span>
            <ul className="list-disc list-inside text-[11px] text-slate-400 space-y-1">
              {briefing.limitations.slice(0, isTechnicalView ? undefined : 3).map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
            {onToggleTechnicalView && (
              <button
                type="button"
                onClick={onToggleTechnicalView}
                className="text-[11px] font-sans text-cyan-400 hover:text-cyan-300 pt-1 inline-block"
              >
                {isTechnicalView ? 'Switch back to Simplified View' : 'Show full technical details (Expert View)'}
              </button>
            )}
          </div>
        </div>
      </details>

      {/* M7B Supplemental Activity Chains, Supporting Findings & Historical AI Archive */}
      <SupplementalIntelligencePanel
        activeCase={activeCase}
        onOpenEvidence={onOpenEvidence}
        isTechnicalView={isTechnicalView}
      />
    </div>
  );
}
