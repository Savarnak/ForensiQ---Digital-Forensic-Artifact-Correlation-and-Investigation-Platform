import React from 'react';
import {
  Database,
  Cpu,
  AlertTriangle,
  GitBranch,
  Lightbulb,
  HelpCircle,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronDown
} from 'lucide-react';
import {
  buildInvestigationStory,
  formatCaseDisplayLabel,
  resolveEvidenceRefs
} from '../utils/investigationExplainer';
import { getLaypersonCaseIntro, getSimpleTextPreview } from '../utils/visualIntelligence';
import SupplementalIntelligencePanel from './SupplementalIntelligencePanel';

export default function InvestigationStory({
  activeCase,
  evidenceList = [],
  evidenceTotal = 0,
  orchestratorResults,
  anomalies = [],
  leads = [],
  onNavigateTab,
  onOpenEvidence,
  isTechnicalView = false
}) {
  if (!activeCase) {
    return (
      <div className="p-8 text-center text-slate-500 font-mono text-xs">
        Select an investigation case from the sidebar to view its journey.
      </div>
    );
  }

  const story = buildInvestigationStory(activeCase, {
    evidenceList,
    evidenceTotal,
    orchestratorResults,
    leads,
    anomalies,
  });
  const { briefing, correlationSummary, unresolvedQuestions, nextSteps } = story;
  const m = briefing.metrics;

  const steps = [
    {
      num: '1',
      title: 'Case Background',
      icon: BookOpen,
      color: 'text-cyan-400 bg-cyan-950 border-cyan-800',
      tag: briefing.operatingSystem,
      summary: isTechnicalView ? briefing.investigationObjective : getLaypersonCaseIntro(activeCase, m),
      detail: briefing.sourceOrigin,
      actionLabel: 'Back to Overview',
      actionTab: 'overview',
    },
    {
      num: '2',
      title: 'Evidence Gathered',
      icon: Database,
      color: 'text-emerald-400 bg-emerald-950 border-emerald-800',
      tag: `${m.totalEvidence} items`,
      summary: `${m.cloudBacked} saved record(s) verified and analyzed; ${m.metadataOnly > 0 ? `${m.metadataOnly} kept as details-only for safety.` : 'all items verified.'}`,
      detail: briefing.scopeOfAnalysis,
      actionLabel: 'Explore Evidence Vault',
      actionTab: 'evidence',
    },
    {
      num: '3',
      title: 'How ForensiQ Analyzed It',
      icon: Cpu,
      color: 'text-purple-400 bg-purple-950 border-purple-800',
      tag: orchestratorResults?.llm_used === false ? 'Rule-based' : 'Recorded run',
      summary: briefing.processingModeLabel,
      detail: 'No original evidence files or programs were ever executed.',
      actionLabel: 'See Agent Pipeline',
      actionTab: 'agent',
    },
    {
      num: '4',
      title: 'Unusual Findings',
      icon: AlertTriangle,
      color: 'text-amber-400 bg-amber-950 border-amber-800',
      tag: `${anomalies.length} found`,
      summary: anomalies.length === 0
        ? 'No unusual findings were recorded for this case.'
        : anomalies.slice(0, 2).map((a) => (isTechnicalView ? a.title : getSimpleTextPreview(a.title, 1))).join(' • '),
      detail: 'Unusual does not mean malicious—each item includes possible legitimate explanations.',
      actionLabel: 'Inspect Unusual Findings',
      actionTab: 'anomalies',
      items: anomalies.slice(0, 4).map((a) => ({
        label: isTechnicalView ? a.title : getSimpleTextPreview(a.title, 1),
        refs: resolveEvidenceRefs(a.evidence_ids || (a.source_filename ? [a.source_filename] : []), evidenceList),
      })),
    },
    {
      num: '5',
      title: 'How Evidence Connects',
      icon: GitBranch,
      color: 'text-teal-400 bg-teal-950 border-teal-800',
      tag: `${correlationSummary.totalRelationships} links`,
      summary: `Found ${correlationSummary.totalEntities} key items connected by ${correlationSummary.totalRelationships} links (${correlationSummary.sampleObserved} direct, ${correlationSummary.sampleInferred} cross-referenced in current view).`,
      detail: 'Cross-referenced links suggest items worth reviewing together, not guaranteed proof of cause.',
      actionLabel: 'Explore Connections',
      actionTab: 'graph',
    },
    {
      num: '6',
      title: 'What to Investigate Next',
      icon: Lightbulb,
      color: 'text-indigo-300 bg-indigo-950 border-indigo-800',
      tag: `${leads.length} items`,
      summary: nextSteps.length > 0
        ? getSimpleTextPreview(nextSteps[0], 1)
        : 'Review the linked records and timeline to decide manual follow-up steps.',
      detail: unresolvedQuestions[0] || 'Every lead requires human review.',
      actionLabel: 'Open Next Steps Board',
      actionTab: 'leads',
      items: leads.slice(0, 4).map((l) => ({
        label: isTechnicalView ? l.title : getSimpleTextPreview(l.title, 1),
        refs: resolveEvidenceRefs(l.supporting_evidence_ids || l.supporting_evidence || [], evidenceList),
      })),
    },
  ];

  return (
    <div className="space-y-5 max-w-5xl mx-auto py-1">
      {/* Compact Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-lg sm:text-xl font-bold text-slate-100">
            Investigation Journey
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            {formatCaseDisplayLabel(activeCase)} • Six visual steps from raw evidence to next actions
          </p>
        </div>
        <div className="flex items-center gap-2 text-[11px] font-sans text-slate-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>Every step links back to saved evidence</span>
        </div>
      </div>

      {/* Vertical Visual Journey Timeline */}
      <div className="relative space-y-3 pl-1 sm:pl-2">
        <div className="hidden sm:block absolute left-7 top-6 bottom-6 w-px bg-slate-800 pointer-events-none" />

        {steps.map((step) => {
          const Icon = step.icon;
          return (
            <div key={step.num} className="relative flex items-start gap-3 sm:gap-4">
              {/* Step Circle */}
              <div className={`w-10 h-10 rounded-xl border flex items-center justify-center shrink-0 z-10 ${step.color}`}>
                <Icon className="w-5 h-5" />
              </div>

              {/* Step Card */}
              <div className="flex-1 bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-2 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[10px] font-mono text-slate-500 uppercase">Step {step.num}</span>
                    <h2 className="text-sm font-bold text-slate-100">{step.title}</h2>
                  </div>
                  <span className="text-[10px] font-sans font-semibold px-2 py-0.5 rounded-full bg-slate-950 border border-slate-800 text-slate-300">
                    {step.tag}
                  </span>
                </div>

                <p className="text-xs text-slate-200 leading-relaxed break-words">
                  {step.summary}
                </p>

                {step.items && step.items.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {step.items.map((it, idx) => {
                      const firstRef = it.refs?.[0];
                      return firstRef && onOpenEvidence ? (
                        <button
                          key={idx}
                          type="button"
                          onClick={() => onOpenEvidence(firstRef.evidenceId || firstRef.fileName)}
                          title={`Inspect ${firstRef.fileName}`}
                          className="text-[10px] font-sans px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500 text-slate-300 max-w-full truncate"
                        >
                          {it.label}
                        </button>
                      ) : (
                        <span key={idx} className="text-[10px] font-sans px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 max-w-full truncate">
                          {it.label}
                        </span>
                      );
                    })}
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 pt-1 flex-wrap">
                  <span className="text-[11px] text-slate-500 break-words">{step.detail}</span>
                  <button
                    type="button"
                    onClick={() => onNavigateTab(step.actionTab)}
                    className="text-[11px] font-sans font-medium text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 shrink-0"
                  >
                    {step.actionLabel} <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Expandable Unresolved Questions */}
      <details open={isTechnicalView} className="bg-slate-900/90 border border-purple-900/40 rounded-xl overflow-hidden group">
        <summary className="px-4 py-3 cursor-pointer list-none flex items-center justify-between text-xs font-sans font-semibold text-purple-200 hover:bg-slate-900">
          <span className="flex items-center gap-2">
            <HelpCircle className="w-4 h-4 text-purple-400" />
            What remains unknown? ({unresolvedQuestions.length} limits)
          </span>
          <ChevronDown className="w-4 h-4 text-slate-400 transition-transform group-open:rotate-180" />
        </summary>
        <ul className="px-4 pb-4 pt-2 border-t border-slate-800 list-disc list-inside space-y-1 text-xs text-slate-300">
          {unresolvedQuestions.map((q, i) => <li key={i}>{q}</li>)}
        </ul>
      </details>

      {/* M7B Supplemental Activity Chains & Historical AI Archive */}
      <SupplementalIntelligencePanel
        activeCase={activeCase}
        onOpenEvidence={onOpenEvidence}
        isTechnicalView={isTechnicalView}
      />
    </div>
  );
}
