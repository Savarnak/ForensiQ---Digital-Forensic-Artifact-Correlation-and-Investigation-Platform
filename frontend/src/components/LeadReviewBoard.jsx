import React, { useState, useMemo, useEffect } from 'react';
import {
  CheckCircle2,
  XCircle,
  HelpCircle,
  AlertOctagon,
  UserCheck,
  ArrowRight,
  Clock,
  FileText,
  ChevronDown,
  Lock,
  Sparkles,
  GitBranch,
  Lightbulb
} from 'lucide-react';
import { approveLead, rejectLead, requestAnalysisLead } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { buildLeadSixQuestions } from '../utils/investigationExplainer';
import { isBenchmarkCaseObj, getSimpleTextPreview } from '../utils/visualIntelligence';
import LeadTraceabilityPanel from './LeadTraceabilityPanel';

export default function LeadReviewBoard({
  activeCase,
  leads,
  evidenceList = [],
  relationships = [],
  nodes = [],
  onLeadUpdated,
  onOpenEvidence,
  isTechnicalView = false
}) {
  const { currentUser } = useAuth();
  const userRole = currentUser?.role || 'INVESTIGATOR';
  const isAdmin = userRole === 'ADMIN';
  const canApproveOrReject = userRole === 'REVIEWER' || isAdmin;
  const isReadOnlyBenchmark = isBenchmarkCaseObj(activeCase) && !isAdmin;

  const nodesById = useMemo(() => {
    const m = {};
    for (const n of nodes) m[String(n.id)] = n;
    return m;
  }, [nodes]);
  const resolveNodeName = (id) => nodesById[String(id)]?.name || id;

  const [reviewingId, setReviewingId] = useState(null);
  const [reviewerId, setReviewerId] = useState(currentUser?.username || 'OFFICER-4099');
  const [reviewNotesByLead, setReviewNotesByLead] = useState({});
  const [errorMsg, setErrorMsg] = useState(null);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [priorityFilter, setPriorityFilter] = useState('ALL');

  // Reset local review state when switching cases to prevent cross-case leakage
  useEffect(() => {
    setReviewingId(null);
    setReviewNotesByLead({});
    setErrorMsg(null);
    setStatusFilter('ALL');
    setPriorityFilter('ALL');
  }, [activeCase?.id]);

  if (!leads || leads.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500 text-xs font-sans space-y-2">
        <UserCheck className="w-8 h-8 text-slate-600 mx-auto" />
        <p className="font-bold text-slate-300">
          {isTechnicalView ? 'Human-in-the-Loop Candidate Lead Review Board' : 'What to Investigate Next'}
        </p>
        <p className="text-[11px] text-slate-400 max-w-lg mx-auto leading-relaxed">
          No follow-up items are currently available for this case.
        </p>
      </div>
    );
  }

  const handleAction = async (leadId, actionType) => {
    if (isReadOnlyBenchmark) return;
    setReviewingId(leadId);
    setErrorMsg(null);
    try {
      let updated;
      const defaultReason =
        actionType === 'APPROVE'
          ? 'Approved by reviewer after cross-referencing case evidence.'
          : actionType === 'REJECT'
          ? 'Rejected: does not satisfy forensic threshold.'
          : 'Requested further analysis.';

      const notes = (reviewNotesByLead[leadId] || '').trim() || defaultReason;

      if (actionType === 'APPROVE') {
        updated = await approveLead(leadId, reviewerId, notes);
      } else if (actionType === 'REJECT') {
        updated = await rejectLead(leadId, reviewerId, notes);
      } else if (actionType === 'REQUEST_ANALYSIS') {
        updated = await requestAnalysisLead(leadId, reviewerId, notes);
      }

      if (updated && onLeadUpdated) {
        onLeadUpdated(updated);
      }
      setReviewNotesByLead((prev) => ({ ...prev, [leadId]: '' }));
    } catch (err) {
      setErrorMsg(`Decision update failed: ${err.message}`);
    } finally {
      setReviewingId(null);
    }
  };

  const getPriorityBadge = (priority) => {
    switch ((priority || '').toUpperCase()) {
      case 'HIGH':
        return 'bg-rose-950/80 text-rose-300 border-rose-700/80';
      case 'MEDIUM':
        return 'bg-amber-950/80 text-amber-300 border-amber-700/80';
      case 'LOW':
        return 'bg-slate-800 text-slate-300 border-slate-700';
      default:
        return 'bg-cyan-950 text-cyan-300 border-cyan-700';
    }
  };

  const getStatusBadge = (status) => {
    const s = (status || '').toUpperCase();
    switch (s) {
      case 'APPROVED':
      case 'INVESTIGATOR_APPROVED':
        return (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-700 inline-flex items-center gap-1 font-semibold">
            <CheckCircle2 className="w-3 h-3" />
            Approved
          </span>
        );
      case 'REJECTED':
      case 'INVESTIGATOR_REJECTED':
        return (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-rose-950 text-rose-300 border border-rose-700 inline-flex items-center gap-1 font-semibold">
            <XCircle className="w-3 h-3" />
            Rejected
          </span>
        );
      case 'NEEDS_MORE_ANALYSIS':
        return (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-purple-950 text-purple-300 border border-purple-700 inline-flex items-center gap-1 font-semibold">
            <HelpCircle className="w-3 h-3" />
            Needs Analysis
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded-full text-[10px] bg-amber-950 text-amber-300 border border-amber-700 inline-flex items-center gap-1 font-semibold">
            <Clock className="w-3 h-3" />
            Awaiting Review
          </span>
        );
    }
  };

  const filteredLeads = leads.filter((l) => {
    const s = (l.status || 'PROPOSED').toUpperCase();
    const p = (l.priority || 'MEDIUM').toUpperCase();

    const matchesStatus =
      statusFilter === 'ALL' ||
      (statusFilter === 'PENDING' && (s === 'PENDING_REVIEW' || s === 'PROPOSED')) ||
      (statusFilter === 'APPROVED' && (s === 'APPROVED' || s === 'INVESTIGATOR_APPROVED')) ||
      (statusFilter === 'REJECTED' && (s === 'REJECTED' || s === 'INVESTIGATOR_REJECTED')) ||
      (statusFilter === 'ANALYSIS' && s === 'NEEDS_MORE_ANALYSIS');

    const matchesPriority = priorityFilter === 'ALL' || p === priorityFilter;
    return matchesStatus && matchesPriority;
  });

  const pendingCount = leads.filter((l) => {
    const s = (l.status || '').toUpperCase();
    return s === 'PROPOSED' || s === 'PENDING_REVIEW';
  }).length;

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-6 shadow-md space-y-5 min-w-0 max-w-full overflow-hidden">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="min-w-0">
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Lightbulb className="w-5 h-5 text-amber-400 shrink-0" />
            <span>{isTechnicalView ? `Candidate Lead Review Board (${leads.length})` : `What to Investigate Next (${leads.length})`}</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Each item highlights a clue worth checking—not a final conclusion or proof of wrongdoing.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {pendingCount > 0 && (
            <span className="px-2.5 py-1 bg-amber-950/80 border border-amber-800 text-amber-300 rounded-full font-sans font-semibold text-[11px]">
              {pendingCount} awaiting review
            </span>
          )}
          {isTechnicalView && (
            <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 px-3 py-1 rounded-lg font-mono text-[11px]">
              <span className="text-slate-500">REVIEWER:</span>
              <input
                type="text"
                value={reviewerId}
                onChange={(e) => setReviewerId(e.target.value)}
                className="bg-transparent text-cyan-400 font-bold w-24 focus:outline-none"
              />
            </div>
          )}
        </div>
      </div>

      {/* Benchmark Read-Only Banner for Non-Admin Users */}
      {isReadOnlyBenchmark && (
        <div className="p-3 bg-slate-950/90 border border-amber-800/60 rounded-xl text-amber-200 text-xs flex items-center gap-2.5">
          <Lock className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            <strong>Shared benchmark case (read-only).</strong> Administrator authorization is required to change review decisions on shared benchmark leads.
          </span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 bg-rose-950/80 border border-rose-800 rounded-lg text-rose-300 text-xs flex items-center gap-2 font-mono break-words">
          <AlertOctagon className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Compact Filters */}
      <div className="flex flex-wrap items-center gap-2 text-xs font-sans">
        {[
          { id: 'ALL', label: `All (${leads.length})` },
          { id: 'PENDING', label: `Awaiting Review (${pendingCount})` },
          { id: 'ANALYSIS', label: `Needs Analysis (${leads.filter((l) => (l.status || '').toUpperCase() === 'NEEDS_MORE_ANALYSIS').length})` },
          { id: 'APPROVED', label: `Approved (${leads.filter((l) => (l.status || '').toUpperCase().includes('APPROV')).length})` },
          { id: 'REJECTED', label: `Rejected (${leads.filter((l) => (l.status || '').toUpperCase().includes('REJECT')).length})` },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setStatusFilter(tab.id)}
            className={`px-3 py-1 rounded-full border transition ${
              statusFilter === tab.id
                ? 'bg-slate-800 border-cyan-500 text-cyan-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}

        <select
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="ml-auto bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-300 text-xs focus:outline-none focus:border-cyan-500"
        >
          <option value="ALL">All priorities</option>
          <option value="HIGH">High priority</option>
          <option value="MEDIUM">Medium priority</option>
          <option value="LOW">Low priority</option>
        </select>
      </div>

      {filteredLeads.length === 0 && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-6 text-center text-slate-400 text-xs">
          No items match the selected filters.
        </div>
      )}

      {/* Visual Lead Cards */}
      <div className="space-y-4">
        {filteredLeads.map((lead) => {
          const leadKey = lead.analysis_details?.lead_id || lead.lead_id || lead.id;
          const upperStatus = (lead.status || 'PENDING_REVIEW').toUpperCase();
          const isPending = !lead.status || upperStatus === 'PROPOSED' || upperStatus === 'PENDING_REVIEW';
          const isActing = reviewingId === (lead.id || leadKey);

          const lineRefs = lead.exact_source_line_references || [];
          const explicitRelIds =
            lead.relationship_ids ||
            lead.supporting_relationships ||
            lead.supporting_relationship_ids ||
            lead.analysis_details?.supporting_relationship_ids ||
            [];
          const explicitActIds =
            lead.supporting_activity_ids ||
            lead.analysis_details?.supporting_activity_ids ||
            [];
          const hasExplicitRelIds = Array.isArray(explicitRelIds) && explicitRelIds.length > 0;
          const hasExplicitTraceability = hasExplicitRelIds || (Array.isArray(explicitActIds) && explicitActIds.length > 0);
          const evidenceStrength =
            lead.analysis_details?.evidence_strength ||
            lead.evidence_strength ||
            null;
          const sixQ = buildLeadSixQuestions(lead, { evidenceList, relationships });
          const nextStepPrimary = sixQ.q5NextSteps[0] || 'Review linked evidence records manually.';
          const connectionLabel = hasExplicitRelIds
            ? `${explicitRelIds.length} explicit link(s)`
            : sixQ.q3Connections.length > 0
            ? `${sixQ.q3Connections.length} nearby artifact link(s)*`
            : 'Shared clue';

          return (
            <div
              key={leadKey}
              className="bg-slate-950 border border-slate-800 hover:border-slate-700 rounded-2xl p-4 sm:p-5 space-y-3.5 transition min-w-0 overflow-hidden"
            >
              {/* Card Title Row */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap min-w-0">
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${getPriorityBadge(lead.priority)}`}>
                    {lead.priority || 'MEDIUM'}
                  </span>
                  <h3 className="font-bold text-slate-100 text-sm break-words">
                    {isTechnicalView ? lead.title : getSimpleTextPreview(lead.title, 1)}
                  </h3>
                </div>
                <div className="flex items-center gap-2 shrink-0 flex-wrap">
                  {hasExplicitTraceability && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] bg-cyan-950/70 text-cyan-300 border border-cyan-800/80 font-mono">
                      Explicit Traceability
                    </span>
                  )}
                  {getStatusBadge(lead.status)}
                  {isTechnicalView && (
                    <span className="text-[10px] font-mono text-slate-500">{leadKey}</span>
                  )}
                </div>
              </div>

              {/* 4-Step Visual Reasoning Flow */}
              <div className="grid grid-cols-1 md:grid-cols-4 gap-2 text-[11px] font-sans items-stretch">
                {/* Step 1: Supporting Evidence */}
                <div className="bg-slate-900/90 border border-emerald-900/50 rounded-xl p-2.5 space-y-1 min-w-0 flex flex-col justify-between">
                  <span className="text-[9px] font-mono uppercase text-emerald-400 font-bold flex items-center gap-1">
                    <FileText className="w-3 h-3 shrink-0" />
                    1. Evidence
                  </span>
                  <div className="text-slate-200 font-medium break-words line-clamp-2">
                    {sixQ.q2SupportingEvidence.length > 0
                      ? `${sixQ.q2SupportingEvidence[0].fileName}${sixQ.q2SupportingEvidence.length > 1 ? ` (+${sixQ.q2SupportingEvidence.length - 1} more)` : ''}`
                      : 'Case records'}
                  </div>
                </div>

                {/* Step 2: Common Connection */}
                <div className="bg-slate-900/90 border border-cyan-900/50 rounded-xl p-2.5 space-y-1 min-w-0 flex flex-col justify-between">
                  <span className="text-[9px] font-mono uppercase text-cyan-400 font-bold flex items-center gap-1">
                    <GitBranch className="w-3 h-3 shrink-0" />
                    2. Connection
                  </span>
                  <div className="text-slate-200 font-medium break-words">
                    {connectionLabel}
                  </div>
                </div>

                {/* Step 3: Discovery */}
                <div className="bg-slate-900/90 border border-indigo-900/50 rounded-xl p-2.5 space-y-1 min-w-0 flex flex-col justify-between">
                  <span className="text-[9px] font-mono uppercase text-indigo-300 font-bold flex items-center gap-1">
                    <Sparkles className="w-3 h-3 shrink-0" />
                    3. Discovery
                  </span>
                  <div className="text-slate-200 line-clamp-2 break-words">
                    {isTechnicalView ? sixQ.q1Discovered : getSimpleTextPreview(sixQ.q1Discovered, 1)}
                  </div>
                </div>

                {/* Step 4: Next Step */}
                <div className="bg-slate-900/90 border border-amber-900/50 rounded-xl p-2.5 space-y-1 min-w-0 flex flex-col justify-between">
                  <span className="text-[9px] font-mono uppercase text-amber-300 font-bold flex items-center gap-1">
                    <ArrowRight className="w-3 h-3 shrink-0" />
                    4. Next step
                  </span>
                  <div className="text-slate-200 line-clamp-2 break-words">
                    {getSimpleTextPreview(nextStepPrimary, 1)}
                  </div>
                </div>
              </div>

              {/* Concise Significance Line */}
              <p className="text-xs text-slate-300 leading-relaxed break-words">
                {isTechnicalView ? sixQ.q4WhyItMatters : getSimpleTextPreview(sixQ.q4WhyItMatters, 2)}
              </p>

              {/* Progressive Disclosure: Supporting Evidence, Limits & Technical Details */}
              <details open={isTechnicalView || hasExplicitTraceability} className="bg-slate-900/50 border border-slate-800 rounded-xl overflow-hidden group">
                <summary className="px-3.5 py-2 cursor-pointer list-none flex items-center justify-between text-[11px] font-sans font-medium text-slate-300 hover:bg-slate-900">
                  <span>Show supporting evidence, traceability, limits &amp; details</span>
                  <ChevronDown className="w-3.5 h-3.5 text-slate-400 transition-transform group-open:rotate-180" />
                </summary>
                <div className="px-3.5 pb-3.5 pt-2 border-t border-slate-800 space-y-3 text-xs">
                  {/* Explicit Evidence-to-Activity-to-Relationship-to-Lead Traceability */}
                  {hasExplicitTraceability && (
                    <LeadTraceabilityPanel
                      activeCase={activeCase}
                      lead={lead}
                      evidenceList={evidenceList}
                      onOpenEvidence={onOpenEvidence}
                      isTechnicalView={isTechnicalView}
                    />
                  )}

                  {/* Qualitative Evidence Strength (never calibrated probability) */}
                  {(evidenceStrength || lead.analysis_details?.confidence_rationale) && (
                    <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 text-[11px] space-y-1">
                      <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">
                        Evidence strength (qualitative — not a calibrated probability)
                      </div>
                      <div className="text-slate-200">
                        {evidenceStrength && <span className="font-semibold text-cyan-300 mr-2">{String(evidenceStrength).replace(/_/g, ' ')}</span>}
                        {lead.analysis_details?.confidence_rationale || ''}
                      </div>
                    </div>
                  )}

                  {/* Clickable Supporting Evidence */}
                  <div className="space-y-1.5">
                    <span className="text-[10px] font-mono uppercase text-emerald-400 font-bold block">
                      Supporting evidence ({sixQ.q2SupportingEvidence.length})
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {sixQ.q2SupportingEvidence.map((ev, i) => (
                        <button
                          key={i}
                          type="button"
                          onClick={() => onOpenEvidence && onOpenEvidence(ev.evidenceId || ev.fileName)}
                          title={ev.matched ? `Open ${ev.relativePath} in Evidence Vault` : ev.raw}
                          className="px-2 py-1 bg-slate-950 border border-slate-700 hover:border-cyan-500 text-emerald-300 rounded text-[11px] font-mono break-all text-left"
                        >
                          {ev.fileName}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Honest note on nearby artifact links vs explicit relationship IDs */}
                  {sixQ.q3Connections.length > 0 && (
                    <div className="space-y-1.5">
                      <span className="text-[10px] font-mono uppercase text-cyan-400 font-bold block">
                        {hasExplicitRelIds
                          ? 'Verified lead-specific connections'
                          : '* Related graph connections referencing the same artifacts (not stored as explicit lead IDs)'}
                      </span>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                        {sixQ.q3Connections.map((rel, i) => (
                          <div key={rel.id || i} className="bg-slate-950 border border-slate-800 rounded p-2 text-[10px] font-mono min-w-0">
                            <div className="text-slate-200 truncate">
                              {resolveNodeName(rel.source)} → {resolveNodeName(rel.target)}
                            </div>
                            <div className="text-slate-400 flex justify-between gap-2">
                              <span className="truncate">{String(rel.relationship_type || rel.relationship || '').replace(/_/g, ' ')}</span>
                              <span className={rel.classification === 'INFERRED' ? 'text-cyan-300 shrink-0' : 'text-emerald-400 shrink-0'}>
                                {rel.classification || 'OBSERVED'}
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Uncertainty / Limits */}
                  {sixQ.q6NotProven.length > 0 && (
                    <div className="space-y-1">
                      <span className="text-[10px] font-mono uppercase text-amber-300 font-bold block">
                        What has NOT been proven
                      </span>
                      <ul className="list-disc list-inside text-[11px] text-slate-400 space-y-0.5">
                        {sixQ.q6NotProven.map((u, i) => <li key={i}>{u}</li>)}
                      </ul>
                    </div>
                  )}

                  {/* Expert technical citations */}
                  {isTechnicalView && lineRefs.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {lineRefs.map((lr, i) => (
                        <span key={i} className="px-2 py-0.5 bg-cyan-950/40 border border-cyan-900/70 text-cyan-300 rounded text-[10px] font-mono break-all">
                          {String(lr)}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Review decision history if present */}
                  {(lead.reviewed_by || lead.reviewer_notes) && (
                    <div className="text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded p-2">
                      Reviewed by <strong className="text-slate-200">{lead.reviewed_by || 'Analyst'}</strong>
                      {lead.reviewer_notes ? `: ${lead.reviewer_notes}` : ''}
                    </div>
                  )}
                </div>
              </details>

              {/* Review Action Bar — Hidden/Disabled on Read-Only Benchmark Cases for Non-Admins */}
              {(isPending || upperStatus === 'NEEDS_MORE_ANALYSIS') && !isReadOnlyBenchmark && (
                <div className="pt-2 border-t border-slate-900 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-2 font-sans text-xs">
                  <input
                    type="text"
                    placeholder="Optional review notes..."
                    value={reviewNotesByLead[leadKey] || ''}
                    onChange={(e) => setReviewNotesByLead((prev) => ({ ...prev, [leadKey]: e.target.value }))}
                    className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
                  />
                  <div className="flex items-center gap-2 shrink-0 flex-wrap">
                    {canApproveOrReject ? (
                      <>
                        <button
                          onClick={() => handleAction(lead.id || leadKey, 'APPROVE')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold rounded-lg transition disabled:opacity-50"
                        >
                          Approve
                        </button>
                        <button
                          onClick={() => handleAction(lead.id || leadKey, 'REQUEST_ANALYSIS')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition disabled:opacity-50"
                        >
                          Needs Analysis
                        </button>
                        <button
                          onClick={() => handleAction(lead.id || leadKey, 'REJECT')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-rose-950/80 hover:bg-rose-900 text-rose-300 rounded-lg border border-rose-800 transition disabled:opacity-50"
                        >
                          Reject
                        </button>
                      </>
                    ) : (
                      <button
                        onClick={() => handleAction(lead.id || leadKey, 'REQUEST_ANALYSIS')}
                        disabled={isActing}
                        className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition disabled:opacity-50"
                      >
                        Request Analysis
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
