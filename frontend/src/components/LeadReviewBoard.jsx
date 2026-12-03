import React, { useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  HelpCircle,
  Sparkles,
  AlertOctagon,
  UserCheck,
  Tag,
  ArrowRight,
  Clock,
  FileText
} from 'lucide-react';
import { approveLead, rejectLead, requestAnalysisLead } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function LeadReviewBoard({ leads, onLeadUpdated }) {
  const { currentUser } = useAuth();
  const userRole = currentUser?.role || 'INVESTIGATOR';
  const canApproveOrReject = userRole === 'REVIEWER' || userRole === 'ADMIN';

  const [reviewingId, setReviewingId] = useState(null);
  const [reviewerId, setReviewerId] = useState(currentUser?.username || 'OFFICER-4099');
  const [reviewNotesByLead, setReviewNotesByLead] = useState({});
  const [errorMsg, setErrorMsg] = useState(null);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [priorityFilter, setPriorityFilter] = useState('ALL');

  if (!leads || leads.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500 text-xs font-mono space-y-2">
        <UserCheck className="w-8 h-8 text-slate-600 mx-auto" />
        <p className="font-bold text-slate-300">Human-in-the-Loop Candidate Lead Review Board</p>
        <p className="text-[11px] text-slate-400 font-sans max-w-lg mx-auto leading-relaxed">
          No sufficiently supported investigative leads are currently available for this case.
          Ingest case artifacts or run the ForensiQ investigation pipeline to synthesize evidence-grounded leads.
        </p>
      </div>
    );
  }

  const handleAction = async (leadId, actionType) => {
    setReviewingId(leadId);
    setErrorMsg(null);
    try {
      let updated;
      const defaultReason =
        actionType === 'APPROVE'
          ? 'Approved by investigator after cross-referencing case forensic evidence.'
          : actionType === 'REJECT'
          ? 'Rejected by investigator: does not satisfy forensic threshold.'
          : 'Requested further deep extraction and technical analysis.';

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
          <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-700 flex items-center gap-1 font-bold">
            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
            OFFICER APPROVED
          </span>
        );
      case 'REJECTED':
      case 'INVESTIGATOR_REJECTED':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-rose-950 text-rose-300 border border-rose-700 flex items-center gap-1 font-bold">
            <XCircle className="w-3 h-3 text-rose-400" />
            REJECTED
          </span>
        );
      case 'NEEDS_MORE_ANALYSIS':
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-purple-950 text-purple-300 border border-purple-700 flex items-center gap-1 font-bold">
            <HelpCircle className="w-3 h-3 text-purple-400" />
            ANALYSIS REQUESTED
          </span>
        );
      default:
        return (
          <span className="px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-700 flex items-center gap-1 font-bold">
            <Clock className="w-3 h-3 text-amber-400" />
            REQUIRES OFFICER REVIEW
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

  const analysisCount = leads.filter(
    (l) => (l.status || '').toUpperCase() === 'NEEDS_MORE_ANALYSIS'
  ).length;

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <UserCheck className="w-5 h-5 text-cyan-400" />
            Human-in-the-Loop Candidate Lead Review Board ({leads.length} Leads)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            ForensiQ outputs evidence-grounded hypotheses. Every consequential lead requires explicit sworn investigator review and sign-off.
          </p>
        </div>

        <div className="flex items-center space-x-3 w-full md:w-auto font-mono text-xs">
          <div className="flex items-center space-x-2 bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg">
            <span className="text-slate-500">OFFICER BADGE:</span>
            <input
              type="text"
              value={reviewerId}
              onChange={(e) => setReviewerId(e.target.value)}
              className="bg-transparent text-cyan-400 font-bold w-28 focus:outline-none border-b border-slate-700 focus:border-cyan-400"
            />
          </div>

          {pendingCount > 0 && (
            <div className="px-2.5 py-1 bg-amber-950/80 border border-amber-800 text-amber-300 rounded-lg font-bold text-[11px]">
              {pendingCount} Pending Review
            </div>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 bg-rose-950/80 border border-rose-800 rounded-lg text-rose-300 text-xs flex items-center gap-2 font-mono">
          <AlertOctagon className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Filter Tabs */}
      <div className="flex flex-wrap items-center gap-2 font-mono text-xs border-b border-slate-800 pb-3">
        <button
          onClick={() => setStatusFilter('ALL')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'ALL' ? 'bg-slate-800 border-cyan-500 text-cyan-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          ALL LEADS ({leads.length})
        </button>

        <button
          onClick={() => setStatusFilter('PENDING')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'PENDING' ? 'bg-amber-950 border-amber-500 text-amber-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          REQUIRES REVIEW ({pendingCount})
        </button>

        <button
          onClick={() => setStatusFilter('APPROVED')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'APPROVED' ? 'bg-emerald-950 border-emerald-500 text-emerald-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          APPROVED ({leads.filter((l) => (l.status || '').toUpperCase().includes('APPROV')).length})
        </button>

        <button
          onClick={() => setStatusFilter('ANALYSIS')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'ANALYSIS' ? 'bg-purple-950 border-purple-500 text-purple-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          ANALYSIS ({analysisCount})
        </button>

        <button
          onClick={() => setStatusFilter('REJECTED')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'REJECTED' ? 'bg-rose-950 border-rose-500 text-rose-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          REJECTED ({leads.filter((l) => (l.status || '').toUpperCase().includes('REJECT')).length})
        </button>

        <div className="ml-auto flex items-center space-x-2">
          <span className="text-slate-500 text-[11px]">PRIORITY:</span>
          <select
            value={priorityFilter}
            onChange={(e) => setPriorityFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-slate-300 focus:outline-none"
          >
            <option value="ALL">ALL PRIORITIES</option>
            <option value="HIGH">HIGH PRIORITY</option>
            <option value="MEDIUM">MEDIUM PRIORITY</option>
            <option value="LOW">LOW PRIORITY</option>
          </select>
        </div>
      </div>

      {/* Empty Filter State */}
      {filteredLeads.length === 0 && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-6 text-center text-slate-400 text-xs font-mono">
          No investigative leads match the selected status or priority filters.
        </div>
      )}

      {/* Leads List */}
      <div className="space-y-4">
        {filteredLeads.map((lead) => {
          const leadKey = lead.lead_id || lead.id;
          const upperStatus = (lead.status || 'PENDING_REVIEW').toUpperCase();
          const isPending = !lead.status || upperStatus === 'PROPOSED' || upperStatus === 'PENDING_REVIEW';
          const isActing = reviewingId === leadKey;

          const supportingEv = lead.supporting_evidence || lead.supporting_evidence_ids || [];
          const lineRefs = lead.exact_source_line_references || [];
          const observedFacts = lead.directly_established_facts || [];
          const inferences = lead.inferences || [];
          const unknowns = lead.unknowns_and_limitations || [];
          const alternatives = lead.alternative_explanations || [];
          const recommendedSteps =
            (lead.recommended_next_action && lead.recommended_next_action.length > 0
              ? lead.recommended_next_action
              : lead.next_recommended_actions) || [];

          const reasoningFactors = lead.reasoning_factors || [];
          const showSeparateReasoningFactors =
            reasoningFactors.length > 0 &&
            (observedFacts.length === 0 ||
              JSON.stringify(reasoningFactors) !== JSON.stringify(observedFacts));

          const confidenceLevel = (
            lead.confidence_level ||
            (typeof lead.confidence === 'number'
              ? lead.confidence >= 0.8
                ? 'HIGH'
                : lead.confidence >= 0.55
                ? 'MODERATE'
                : 'LOW'
              : 'UNRATED')
          ).toUpperCase();

          const getConfidenceBadgeStyle = (lvl) => {
            switch (lvl) {
              case 'HIGH':
                return 'bg-emerald-950/60 text-emerald-300 border-emerald-800/70';
              case 'MODERATE':
                return 'bg-cyan-950/60 text-cyan-300 border-cyan-800/70';
              default:
                return 'bg-slate-800 text-slate-300 border-slate-700';
            }
          };

          return (
            <div
              key={leadKey}
              className={`bg-slate-950 border rounded-xl p-5 space-y-4 transition ${
                isPending ? 'border-amber-900/40 hover:border-amber-700/80' : 'border-slate-800'
              }`}
            >
              {/* Card Header: Title, Priority, Qualitative Confidence, Review Status */}
              <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2 border-b border-slate-900 pb-3">
                <div className="flex items-center space-x-2 flex-wrap gap-y-1">
                  <span className={`px-2.5 py-0.5 rounded text-[10px] font-mono font-bold border ${getPriorityBadge(lead.priority)}`}>
                    {lead.priority || 'MEDIUM'} PRIORITY
                  </span>
                  <span
                    title={lead.confidence_rationale || lead.confidence_methodology || 'Qualitative evidentiary strength'}
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${getConfidenceBadgeStyle(confidenceLevel)}`}
                  >
                    CONFIDENCE: {confidenceLevel}
                  </span>
                  <span className="font-bold text-slate-100 text-sm">{lead.title}</span>
                </div>

                <div className="flex items-center space-x-2 shrink-0">
                  {getStatusBadge(lead.status)}
                  <span className="text-[10px] font-mono text-slate-500">ID: {leadKey}</span>
                </div>
              </div>

              {/* Description & Hypothesis */}
              <div className="space-y-3">
                <div className="space-y-1">
                  <p className="text-slate-300 text-xs leading-relaxed font-sans">{lead.summary}</p>
                  {lead.investigative_hypothesis && (
                    <p className="text-slate-400 text-[11px] leading-relaxed font-sans bg-slate-900/50 border border-slate-800/80 rounded-lg px-3 py-2">
                      <span className="font-mono text-[10px] uppercase text-cyan-400 font-bold mr-1.5">
                        Investigative Hypothesis:
                      </span>
                      {lead.investigative_hypothesis}
                    </p>
                  )}
                </div>

                {/* Structured Evidence-Grounded Facts vs Inferences vs Unknowns vs Alternatives */}
                {(observedFacts.length > 0 ||
                  inferences.length > 0 ||
                  unknowns.length > 0 ||
                  alternatives.length > 0) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1 font-mono text-xs">
                    {observedFacts.length > 0 && (
                      <div className="bg-emerald-950/20 border border-emerald-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-emerald-400 font-bold uppercase block mb-1">
                          ✓ Observed Facts (Directly Established):
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {observedFacts.map((f, i) => (
                            <li key={i}>{f}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {inferences.length > 0 && (
                      <div className="bg-amber-950/20 border border-amber-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-amber-400 font-bold uppercase block mb-1">
                          ? Inferred Possibilities:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {inferences.map((inf, i) => (
                            <li key={i}>{inf}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {unknowns.length > 0 && (
                      <div className="bg-rose-950/20 border border-rose-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-rose-400 font-bold uppercase block mb-1">
                          ⚠ What Remains Unknown / Limitations:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {unknowns.map((u, i) => (
                            <li key={i}>{u}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {alternatives.length > 0 && (
                      <div className="bg-blue-950/20 border border-blue-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-blue-400 font-bold uppercase block mb-1">
                          ℹ Alternative Explanations:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {alternatives.map((alt, i) => (
                            <li key={i}>{alt}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {/* Transparent Reasoning, Confidence & Priority Rationale */}
                {(showSeparateReasoningFactors || lead.priority_rationale || lead.confidence_rationale) && (
                  <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 space-y-1.5 font-mono text-xs">
                    <span className="text-[10px] text-cyan-400 uppercase font-bold flex items-center gap-1">
                      <Sparkles className="w-3 h-3 text-cyan-400" />
                      Priority, Confidence & Reasoning Rationale
                    </span>
                    {lead.priority_rationale && (
                      <p className="text-slate-300 text-[11px] font-sans">{lead.priority_rationale}</p>
                    )}
                    {lead.confidence_rationale && (
                      <p className="text-slate-400 text-[11px] font-sans">{lead.confidence_rationale}</p>
                    )}
                    {showSeparateReasoningFactors && (
                      <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                        {reasoningFactors.map((f, i) => (
                          <li key={i}>{f}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {/* Recommended Investigation Steps */}
                {recommendedSteps.length > 0 && (
                  <div className="bg-slate-900/40 p-3 rounded-lg border border-slate-800/80 space-y-1 font-mono text-xs">
                    <span className="text-[10px] text-emerald-400 uppercase font-bold">
                      Recommended Investigation Steps:
                    </span>
                    <ul className="space-y-0.5 text-slate-300 text-[11px]">
                      {recommendedSteps.map((act, i) => (
                        <li key={i} className="flex items-start space-x-1.5">
                          <ArrowRight className="w-3 h-3 text-emerald-400 shrink-0 mt-0.5" />
                          <span>{act}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              {/* Supporting Evidence & Line References */}
              {(supportingEv.length > 0 || lineRefs.length > 0) && (
                <div className="space-y-2 pt-2 border-t border-slate-900 font-mono text-xs">
                  <span className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
                    <Tag className="w-3 h-3 text-cyan-400" />
                    Supporting Evidence & Source Line References
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {supportingEv.map((ev, i) => (
                      <span
                        key={`ev-${i}`}
                        className="px-2 py-1 bg-slate-900 border border-slate-800 text-emerald-400 rounded text-[11px] font-bold flex items-center gap-1"
                      >
                        <FileText className="w-3 h-3 text-emerald-500" />
                        {typeof ev === 'object' ? (ev.file_name || JSON.stringify(ev)) : String(ev)}
                      </span>
                    ))}
                    {lineRefs.map((lr, i) => (
                      <span
                        key={`lr-${i}`}
                        className="px-2 py-1 bg-cyan-950/40 border border-cyan-900/70 text-cyan-300 rounded text-[11px]"
                      >
                        {String(lr)}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Human Review Decision Record (when reviewed) */}
              {(lead.reviewed_by || lead.reviewed_at || lead.reviewer_notes) && (
                <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5 text-[11px] font-mono text-slate-300 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                    <span>
                      Reviewed by: <strong className="text-cyan-300">{lead.reviewed_by || 'Investigator'}</strong>
                    </span>
                    {lead.reviewed_at && (
                      <span className="text-[10px] text-slate-500">{String(lead.reviewed_at)}</span>
                    )}
                  </div>
                  {lead.reviewer_notes && (
                    <p className="text-slate-300 font-sans">Notes: {lead.reviewer_notes}</p>
                  )}
                </div>
              )}

              {/* Legal Disclaimer */}
              {lead.disclaimer && (
                <div className="text-[10px] text-slate-500 italic bg-slate-950 p-2 rounded border border-slate-900">
                  {lead.disclaimer}
                </div>
              )}

              {/* Review Actions if Pending (or Needs More Analysis) */}
              {(isPending || upperStatus === 'NEEDS_MORE_ANALYSIS') && (
                <div className="pt-3 border-t border-slate-900 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 font-mono text-xs">
                  <div className="flex-1">
                    <input
                      type="text"
                      placeholder="Optional review notes or justification..."
                      value={reviewNotesByLead[leadKey] || ''}
                      onChange={(e) =>
                        setReviewNotesByLead((prev) => ({ ...prev, [leadKey]: e.target.value }))
                      }
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="flex items-center space-x-2 shrink-0 flex-wrap gap-y-2">
                    {canApproveOrReject ? (
                      <>
                        <button
                          onClick={() => handleAction(leadKey, 'APPROVE')}
                          disabled={isActing}
                          className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold rounded-lg transition flex items-center space-x-1 disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Approve Lead</span>
                        </button>

                        <button
                          onClick={() => handleAction(leadKey, 'REQUEST_ANALYSIS')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition flex items-center space-x-1 disabled:opacity-50"
                        >
                          <HelpCircle className="w-3.5 h-3.5" />
                          <span>Request Analysis</span>
                        </button>

                        <button
                          onClick={() => handleAction(leadKey, 'REJECT')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-rose-950/80 hover:bg-rose-900 text-rose-300 rounded-lg border border-rose-800 transition flex items-center space-x-1 disabled:opacity-50"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          <span>Reject</span>
                        </button>
                      </>
                    ) : (
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleAction(leadKey, 'REQUEST_ANALYSIS')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition flex items-center space-x-1 disabled:opacity-50"
                        >
                          <HelpCircle className="w-3.5 h-3.5" />
                          <span>Request Analysis</span>
                        </button>
                        <span className="text-[10px] text-amber-400 bg-amber-950/60 px-2 py-1 rounded border border-amber-800">
                          Reviewer/Admin approval required
                        </span>
                      </div>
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
