import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  GitBranch,
  Layers,
  ShieldAlert,
  Sparkles,
  RefreshCw,
  AlertCircle,
  Lock,
  UserCheck,
  MessageSquare,
  HardDriveDownload,
  Play,
  Trash2,
  X
} from 'lucide-react';
import {
  fetchCaseFindings,
  fetchSupplementalIntelligenceSummary
} from '../services/api';

const FRIENDLY_CHAIN_TITLE = {
  APPLICATION_LIFECYCLE: 'Software usage and installer removal',
  ACCOUNT_ACTIVITY: 'Connecting a computer account to deleted files',
  COMMUNICATION_ACTIVITY: 'Matching communication records across applications',
};

const FRIENDLY_CATEGORY_BADGE = {
  APPLICATION_LIFECYCLE: 'bg-cyan-950/70 text-cyan-200 border-cyan-800',
  ACCOUNT_ACTIVITY: 'bg-emerald-950/70 text-emerald-200 border-emerald-800',
  COMMUNICATION_ACTIVITY: 'bg-indigo-950/70 text-indigo-200 border-indigo-800',
};

function shortDate(ts) {
  if (!ts) return 'Time unknown';
  return String(ts).replace('T', ' ').replace(/\.\d+Z$/, ' UTC').replace(/Z$/, ' UTC').slice(0, 22);
}

function friendlySourceName(ref = '') {
  const s = String(ref || '');
  const base = s.split(/[\\/]/).pop() || s;
  return base.replace(/@0x[0-9A-Fa-f]+$/i, '').replace(/:lines?.*$/i, '');
}

function NodeCard({ icon: Icon, title, subtitle, meta, accent = 'cyan', active, onClick }) {
  const ring = {
    cyan: active ? 'border-cyan-400 bg-cyan-950/50' : 'border-cyan-800/70 bg-slate-900/90 hover:border-cyan-500',
    emerald: active ? 'border-emerald-400 bg-emerald-950/50' : 'border-emerald-800/70 bg-slate-900/90 hover:border-emerald-500',
    amber: active ? 'border-amber-400 bg-amber-950/40' : 'border-amber-800/70 bg-slate-900/90 hover:border-amber-500',
    indigo: active ? 'border-indigo-400 bg-indigo-950/50' : 'border-indigo-800/70 bg-slate-900/90 hover:border-indigo-500',
  }[accent] || 'border-slate-700 bg-slate-900';

  return (
    <button
      type="button"
      onClick={onClick}
      className={`text-left rounded-xl border p-3 transition-colors min-w-[160px] flex-1 ${ring}`}
    >
      <div className="flex items-center gap-2 mb-1">
        <Icon className="w-3.5 h-3.5 text-slate-200 shrink-0" />
        <span className="text-xs font-semibold text-slate-100 truncate">{title}</span>
      </div>
      <div className="text-[11px] text-slate-300 truncate">{subtitle}</div>
      {meta && <div className="text-[10px] text-slate-400 mt-1 truncate">{meta}</div>}
    </button>
  );
}

function Connector({ dashed = false, label }) {
  return (
    <div className="flex sm:flex-col items-center justify-center gap-1 px-1 py-1 shrink-0">
      <div className={`w-6 sm:w-10 h-0 border-t-2 ${dashed ? 'border-dashed border-amber-400' : 'border-solid border-emerald-400'}`} />
      {label && (
        <span className={`text-[9px] font-sans whitespace-nowrap ${dashed ? 'text-amber-300' : 'text-emerald-300'}`}>
          {label}
        </span>
      )}
    </div>
  );
}

export default function SupplementalIntelligencePanel({
  activeCase,
  onOpenEvidence,
  isTechnicalView = false,
}) {
  const caseId = activeCase?.id || '';
  const [summary, setSummary] = useState(null);
  const [chains, setChains] = useState([]);
  const [activities, setActivities] = useState([]);
  const [relationships, setRelationships] = useState([]);
  const [findings, setFindings] = useState([]);
  const [hypotheses, setHypotheses] = useState([]);
  const [aiHyps, setAiHyps] = useState([]);
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    setSelectedNode(null);
    if (!caseId) {
      setSummary(null);
      setChains([]);
      setActivities([]);
      setRelationships([]);
      setFindings([]);
      setHypotheses([]);
      setAiHyps([]);
      setError(null);
      return;
    }

    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError(null);

    (async () => {
      try {
        const sumRes = await fetchSupplementalIntelligenceSummary(caseId, { signal: controller.signal });
        if (cancelled) return;
        setSummary(sumRes);
        if (!sumRes || !sumRes.has_supplemental_intelligence) {
          setChains([]);
          setActivities([]);
          setRelationships([]);
          setFindings([]);
          setHypotheses([]);
          setAiHyps([]);
          return;
        }
        const [chRes, actRes, relRes, sfRes, dhRes, aiRes] = await Promise.all([
          fetchCaseFindings(caseId, { findingType: 'ACTIVITY_CHAIN', limit: 50, signal: controller.signal }),
          fetchCaseFindings(caseId, { findingType: 'RECONSTRUCTED_ACTIVITY', limit: 200, signal: controller.signal }),
          fetchCaseFindings(caseId, { findingType: 'ACTIVITY_RELATIONSHIP', limit: 200, signal: controller.signal }),
          fetchCaseFindings(caseId, { findingType: 'SUPPORTING_FINDING', limit: 50, signal: controller.signal }),
          fetchCaseFindings(caseId, { findingType: 'DETERMINISTIC_HYPOTHESIS', limit: 50, signal: controller.signal }),
          fetchCaseFindings(caseId, { findingType: 'HISTORICAL_AI_HYPOTHESIS', limit: 50, signal: controller.signal }),
        ]);
        if (cancelled) return;
        setChains(chRes?.items || []);
        setActivities(actRes?.items || []);
        setRelationships(relRes?.items || []);
        setFindings(sfRes?.items || []);
        setHypotheses(dhRes?.items || []);
        setAiHyps(aiRes?.items || []);
      } catch (err) {
        if (cancelled || err?.name === 'AbortError') return;
        setError(err?.message || 'Unable to load supplemental intelligence.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [caseId, reloadTick]);

  const actById = useMemo(() => {
    const map = {};
    for (const row of activities) {
      const a = row.content || {};
      if (a.activity_id) map[a.activity_id] = a;
    }
    return map;
  }, [activities]);

  const relById = useMemo(() => {
    const map = {};
    for (const row of relationships) {
      const r = row.content || {};
      if (r.relationship_id) map[r.relationship_id] = r;
    }
    return map;
  }, [relationships]);

  if (!caseId) return null;
  if (loading) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 flex items-center gap-3 text-xs text-slate-400">
        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400 shrink-0" />
        <span>Loading reconstructed activity diagrams...</span>
      </div>
    );
  }
  if (error) {
    return (
      <div className="bg-slate-900 border border-rose-900/60 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-rose-300">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
        <button type="button" onClick={() => setReloadTick((t) => t + 1)} className="px-3 py-1 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-200 hover:border-cyan-500">
          Retry
        </button>
      </div>
    );
  }
  if (!summary || !summary.has_supplemental_intelligence) return null;

  const sc = summary.supplemental_counts || {};

  // Group APPLICATION_LIFECYCLE chain nodes cleanly into Install / Run / Recycle Bin columns
  const renderChainDiagram = (ch) => {
    const rels = (ch.relationship_ids || []).map((id) => relById[id]).filter(Boolean);
    const nodeActs = [];
    const seen = new Set();
    for (const r of rels) {
      for (const aid of [r.source_activity_id, r.target_activity_id]) {
        if (aid && !seen.has(aid) && actById[aid]) {
          seen.add(aid);
          nodeActs.push(actById[aid]);
        }
      }
    }

    if (ch.category === 'APPLICATION_LIFECYCLE') {
      const installs = nodeActs.filter((a) => a.activity_category === 'APPLICATION_INSTALLATION');
      const execs = nodeActs.filter((a) => a.activity_category === 'APPLICATION_EXECUTION');
      const dels = nodeActs.filter((a) => a.activity_category === 'FILE_DELETION');

      return (
        <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-1 overflow-x-auto">
          <NodeCard
            icon={HardDriveDownload}
            accent="cyan"
            title="Installed"
            subtitle={installs.length ? installs.map((a) => a.application_or_object).slice(0, 2).join(', ') : 'Not recorded'}
            meta={installs[0] ? shortDate(installs[0].original_timestamp) : `${installs.length} record(s)`}
            active={selectedNode?.group === 'install'}
            onClick={() => setSelectedNode({ group: 'install', title: 'Software installation records', items: installs, note: 'Wise installer logs record local install times; they do not prove execution.' })}
          />
          <Connector dashed label={isTechnicalView ? 'INFERRED_FILENAME_MATCH' : 'Same filename'} />
          <NodeCard
            icon={Play}
            accent="amber"
            title="Ran on computer"
            subtitle={execs.length ? execs.map((a) => a.application_or_object).slice(0, 2).join(', ') : 'Not recorded'}
            meta={execs[0] ? `${execs.length} program(s) • ${shortDate(execs[0].normalized_timestamp)}` : '0 records'}
            active={selectedNode?.group === 'exec'}
            onClick={() => setSelectedNode({ group: 'exec', title: 'Program execution records', items: execs, note: 'Prefetch records show loader execution and only the latest run timestamp.' })}
          />
          <Connector dashed label={isTechnicalView ? 'INFERRED_FILENAME_MATCH' : 'Same filename'} />
          <NodeCard
            icon={Trash2}
            accent="amber"
            title="Moved to Recycle Bin"
            subtitle={dels.length ? dels.map((a) => a.application_or_object).slice(0, 2).join(', ') : 'Not recorded'}
            meta={dels[0] ? `${dels.length} file(s) • ${shortDate(dels[0].normalized_timestamp)}` : '0 records'}
            active={selectedNode?.group === 'del'}
            onClick={() => setSelectedNode({ group: 'del', title: 'Recycle Bin removal records', items: dels, note: 'Moving installers to the Recycle Bin may be routine cleanup; it does not prove concealment.' })}
          />
        </div>
      );
    }

    if (ch.category === 'ACCOUNT_ACTIVITY') {
      const accts = nodeActs.filter((a) => a.activity_category === 'ACCOUNT_OBSERVATION');
      const dels = nodeActs.filter((a) => a.activity_category === 'FILE_DELETION');
      return (
        <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-1 overflow-x-auto">
          <NodeCard
            icon={UserCheck}
            accent="emerald"
            title="Computer account"
            subtitle={accts[0]?.application_or_object || 'Local account'}
            meta={isTechnicalView ? (accts[0]?.target || 'SAM SID') : 'Local Windows account'}
            active={selectedNode?.group === 'acct'}
            onClick={() => setSelectedNode({ group: 'acct', title: 'Computer account metadata', items: accts, note: 'Account ownership does NOT prove who physically used the laptop.' })}
          />
          <Connector label={isTechnicalView ? 'SAME_ACCOUNT_IDENTIFIER' : 'Exact ID match'} />
          <NodeCard
            icon={Lock}
            accent="emerald"
            title="Matching ID"
            subtitle={`${rels.length} linked deletion(s)`}
            meta="Observed exact match"
            active={false}
            onClick={() => setSelectedNode({ group: 'acct', title: 'Account ID link', items: accts.concat(dels), note: 'The Recycle Bin folder SID matches the local Windows account SID exactly.' })}
          />
          <Connector label={isTechnicalView ? 'SAME_ACCOUNT_IDENTIFIER' : 'Exact ID match'} />
          <NodeCard
            icon={Trash2}
            accent="emerald"
            title="Recycle Bin records"
            subtitle={`${dels.length} deleted installer(s)`}
            meta={dels[0] ? shortDate(dels[0].normalized_timestamp) : 'INFO2'}
            active={selectedNode?.group === 'acct_del'}
            onClick={() => setSelectedNode({ group: 'acct_del', title: 'Recycle Bin entries for this account', items: dels, note: 'Routine cleanup is a valid alternative explanation.' })}
          />
        </div>
      );
    }

    if (ch.category === 'COMMUNICATION_ACTIVITY') {
      const agentActs = nodeActs.filter((a) => String(a.action || '').includes('AGENT'));
      const dbxActs = nodeActs.filter((a) => String(a.action || '').includes('DBX'));
      return (
        <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-1 overflow-x-auto">
          <NodeCard
            icon={MessageSquare}
            accent="indigo"
            title="Forté Agent"
            subtitle={`${agentActs.length} newsgroup header(s)`}
            meta="Downloaded content"
            active={selectedNode?.group === 'agent'}
            onClick={() => setSelectedNode({ group: 'agent', title: 'Forté Agent matched records', items: agentActs.slice(0, 8), note: 'Downloaded newsgroup articles do NOT prove the laptop user authored them.' })}
          />
          <Connector label={isTechnicalView ? 'SAME_MESSAGE_IDENTIFIER' : `${rels.length} exact matches`} />
          <NodeCard
            icon={GitBranch}
            accent="emerald"
            title="Same Message IDs"
            subtitle={`${rels.length} exact match(es)`}
            meta="Observed exact match"
            active={false}
            onClick={() => setSelectedNode({ group: 'comm_mid', title: 'Exact shared Message-IDs', items: agentActs.slice(0, 6), note: 'Exact RFC Message-ID equality across both newsgroup clients.' })}
          />
          <Connector label={isTechnicalView ? 'SAME_MESSAGE_IDENTIFIER' : `${rels.length} exact matches`} />
          <NodeCard
            icon={MessageSquare}
            accent="indigo"
            title="Outlook Express"
            subtitle={`${dbxActs.length} matching message(s)`}
            meta="Downloaded content"
            active={selectedNode?.group === 'dbx'}
            onClick={() => setSelectedNode({ group: 'dbx', title: 'Outlook Express matched records', items: dbxActs.slice(0, 8), note: 'Presence in a newsgroup store does not establish authorship.' })}
          />
        </div>
      );
    }

    return null;
  };

  return (
    <section className="space-y-4">
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        {/* Header + Legend */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2 min-w-0">
            <Layers className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-sm font-bold text-slate-100">
              {isTechnicalView ? 'Supplemental Activity Reconstruction (Phase 8D)' : 'Reconstructed Activity Diagrams'}
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 border-t-2 border-solid border-emerald-400" />
              Exact match
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 border-t-2 border-dashed border-amber-400" />
              Same filename (inferred)
            </span>
          </div>
        </div>

        {/* Compact Metrics Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
          {[
            { label: isTechnicalView ? 'RECONSTRUCTED_ACTIVITY' : 'Activities', value: sc.RECONSTRUCTED_ACTIVITY || 0 },
            { label: isTechnicalView ? 'ACTIVITY_RELATIONSHIP' : 'Connections', value: sc.ACTIVITY_RELATIONSHIP || 0 },
            { label: isTechnicalView ? 'ACTIVITY_CHAIN' : 'Diagrams', value: sc.ACTIVITY_CHAIN || 0 },
            { label: isTechnicalView ? 'SUPPORTING_FINDING' : 'Supporting clues', value: sc.SUPPORTING_FINDING || 0 },
            { label: isTechnicalView ? 'DETERMINISTIC_HYPOTHESIS' : 'Hypotheses', value: sc.DETERMINISTIC_HYPOTHESIS || 0 },
            { label: isTechnicalView ? 'HISTORICAL_AI_HYPOTHESIS' : 'Previous AI', value: sc.HISTORICAL_AI_HYPOTHESIS || 0 },
          ].map((stat) => (
            <div key={stat.label} className="bg-slate-950/80 border border-slate-800 rounded-xl px-3 py-2 min-w-0">
              <div className="text-lg font-bold text-cyan-300 tabular-nums">{stat.value}</div>
              <div className="text-[10px] text-slate-400 truncate" title={stat.label}>{stat.label}</div>
            </div>
          ))}
        </div>

        {/* Data-Driven Visual Chain Cards */}
        <div className="space-y-3">
          {chains.map((item) => {
            const ch = item.content || {};
            const title = isTechnicalView ? ch.title : (FRIENDLY_CHAIN_TITLE[ch.category] || ch.title);
            const badge = FRIENDLY_CATEGORY_BADGE[ch.category] || 'bg-slate-800 text-slate-200 border-slate-700';
            return (
              <div key={item.id} className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <GitBranch className="w-4 h-4 text-cyan-400 shrink-0" />
                    <h3 className="text-xs sm:text-sm font-semibold text-slate-100 break-words">{title}</h3>
                  </div>
                  <span className={`text-[10px] px-2 py-0.5 rounded-full border shrink-0 ${badge}`}>
                    {ch.relationship_ids?.length || 0} connection(s)
                  </span>
                </div>
                {renderChainDiagram(ch)}
                {ch.limitations && ch.limitations[0] && (
                  <p className="text-[11px] text-amber-300/90 flex items-start gap-1.5 pt-1">
                    <ShieldAlert className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                    <span>{ch.limitations[0]}</span>
                  </p>
                )}
              </div>
            );
          })}
        </div>

        {/* Clicked Node Detail Drawer */}
        {selectedNode && (
          <div className="bg-slate-950 border border-cyan-800/70 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-bold text-cyan-300">{selectedNode.title}</h4>
              <button type="button" onClick={() => setSelectedNode(null)} className="text-slate-400 hover:text-slate-100">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-[11px] text-amber-200/90">{selectedNode.note}</p>
            <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
              {(selectedNode.items || []).map((a) => (
                <div key={a.activity_id} className="bg-slate-900 border border-slate-800 rounded-lg p-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-100 break-words">{a.application_or_object}</div>
                    <div className="text-slate-400">
                      {shortDate(a.normalized_timestamp || a.original_timestamp)} •{' '}
                      {isTechnicalView ? (a.source_references || [])[0] : friendlySourceName((a.source_references || [])[0])}
                    </div>
                  </div>
                  {(a.supporting_evidence_ids || [])[0] && onOpenEvidence && (
                    <button
                      type="button"
                      onClick={() => onOpenEvidence(a.supporting_evidence_ids[0])}
                      className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-emerald-300 hover:border-cyan-500 shrink-0"
                    >
                      {isTechnicalView ? a.supporting_evidence_ids[0] : 'Open source'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Supporting Clues & Investigation Hypotheses */}
        {(findings.length > 0 || hypotheses.length > 0) && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
            <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-3.5 space-y-2 min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                <Activity className="w-3.5 h-3.5 shrink-0" />
                <span>{isTechnicalView ? `Supporting Findings (${findings.length})` : `Supporting clues (${findings.length})`}</span>
              </div>
              {findings.map((f) => {
                const fc = f.content || {};
                return (
                  <div key={f.id} className="text-xs bg-slate-900/80 border border-slate-800 rounded-lg p-2.5 space-y-1">
                    <div className="font-semibold text-slate-100 break-words">{fc.title}</div>
                    <p className="text-[11px] text-slate-400 break-words">{fc.summary}</p>
                  </div>
                );
              })}
            </div>

            <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-3.5 space-y-2 min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
                <Lock className="w-3.5 h-3.5 shrink-0" />
                <span>{isTechnicalView ? `Deterministic Hypotheses (${hypotheses.length})` : `Investigation hypotheses (${hypotheses.length})`}</span>
              </div>
              {hypotheses.map((h) => {
                const hc = h.content || {};
                return (
                  <div key={h.id} className="text-xs bg-slate-900/80 border border-slate-800 rounded-lg p-2.5 space-y-1">
                    <p className="text-[11px] text-slate-200 break-words">{hc.statement}</p>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Previous AI Assessments (Clearly Separate, Zero Live Calls) */}
        {aiHyps.length > 0 && (
          <div className="bg-indigo-950/20 border border-indigo-900/50 rounded-xl p-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-indigo-200">
              <span className="flex items-center gap-2">
                <Sparkles className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                {isTechnicalView ? `Historical AI Hypotheses (${aiHyps.length})` : `Previous AI assessments (${aiHyps.length})`}
              </span>
              <span className="text-[10px] text-slate-400 font-normal">Read-only archive • Zero live AI calls</span>
            </div>
            <div className="space-y-2">
              {aiHyps.map((a) => {
                const ac = a.content || {};
                const prov = a.provenance || {};
                return (
                  <div key={a.id} className="bg-slate-950/80 border border-slate-800 rounded-lg p-2.5 space-y-1 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[10px] px-2 py-0.5 rounded bg-indigo-950 border border-indigo-800 text-indigo-200">
                        {ac.source_run_label || prov.milestone || 'Archive'}
                      </span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-amber-950/60 border border-amber-800 text-amber-200">
                        {prov.verification_status || ac.claim_verification?.status || 'PARTIALLY_SUPPORTED'}
                      </span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
                        {prov.novelty_class || 'EXISTING_LIMITATION_PRESERVED'}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-200 break-words">{ac.statement}</p>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
