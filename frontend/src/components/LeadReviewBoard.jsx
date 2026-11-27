import React, { useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  HelpCircle,
  ShieldAlert,
  Sparkles,
  FileText,
  AlertOctagon,
  UserCheck,
  Tag,
  ArrowRight,
  Filter,
  Search,
  Info,
  Clock,
  ShieldCheck
} from 'lucide-react';
import { approveLead, rejectLead, requestAnalysisLead } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function LeadReviewBoard({ leads, onLeadUpdated }) {
  const { currentUser } = useAuth();
  const userRole = currentUser?.role || 'INVESTIGATOR';
  const canApproveOrReject = userRole === 'REVIEWER' || userRole === 'ADMIN';

  const [reviewingId, setReviewingId] = useState(null);
  const [reviewerId, setReviewerId] = useState(currentUser?.username || 'OFFICER-4099');
  const [reviewNotes, setReviewNotes] = useState('');
  const [errorMsg, setErrorMsg] = useState(null);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [priorityFilter, setPriorityFilter] = useState('ALL');

  if (!leads || leads.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500 text-xs font-mono space-y-2">
        <UserCheck className="w-8 h-8 text-slate-600 mx-auto" />
        <p className="font-bold text-slate-400">Human-in-the-Loop Candidate Lead Review Board</p>
        <p className="text-[11px] text-slate-600 font-sans">
          No candidate leads generated yet. Run the ForensiQ investigation to generate explainable candidate leads.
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
          ? 'Approved by investigator after cross-referencing digital evidence.'
          : actionType === 'REJECT'
          ? 'Rejected by investigator: does not satisfy forensic threshold.'
          : 'Requested further deep extraction and technical analysis.';

      const notes = reviewNotes.trim() || defaultReason;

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
      setReviewNotes('');
    } catch (err) {
      setErrorMsg(`Decision update failed: ${err.message}`);
    } finally {
      setReviewingId(null);
    }
  };

  const getPriorityBadge = (priority) => {
    switch (priority) {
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
          <span className="px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-700 flex items-center gap-1 font-bold animate-pulse">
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
      (statusFilter === 'REJECTED' && (s === 'REJECTED' || s === 'INVESTIGATOR_REJECTED'));

    const matchesPriority = priorityFilter === 'ALL' || p === priorityFilter;

    return matchesStatus && matchesPriority;
  });

  const pendingCount = leads.filter((l) => {
    const s = (l.status || '').toUpperCase();
    return s === 'PROPOSED' || s === 'PENDING_REVIEW';
  }).length;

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
            <div className="px-2.5 py-1 bg-amber-950/80 border border-amber-800 text-amber-300 rounded-lg font-bold text-[11px] animate-pulse">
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
          APPROVED ({leads.filter((l) => (l.status || '').includes('APPROV')).length})
        </button>

        <button
          onClick={() => setStatusFilter('REJECTED')}
          className={`px-3 py-1 rounded-lg border transition ${
            statusFilter === 'REJECTED' ? 'bg-rose-950 border-rose-500 text-rose-300 font-bold' : 'bg-slate-950 border-slate-800 text-slate-400'
          }`}
        >
          REJECTED ({leads.filter((l) => (l.status || '').includes('REJECT')).length})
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

      {/* Leads List */}
      <div className="space-y-4">
        {filteredLeads.map((lead) => {
          const isPending = !lead.status || lead.status === 'PROPOSED' || lead.status === 'PENDING_REVIEW';
          const isActing = reviewingId === lead.lead_id;
          const supportingEv = lead.supporting_evidence || [];

          return (
            <div
              key={lead.lead_id}
              className={`bg-slate-950 border rounded-xl p-5 space-y-4 transition ${
                isPending ? 'border-amber-900/40 hover:border-amber-700/80' : 'border-slate-800'
              }`}
            >
              {/* Card Header */}
              <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2 border-b border-slate-900 pb-3">
                <div className="flex items-center space-x-2 flex-wrap gap-y-1">
                  <span className={`px-2.5 py-0.5 rounded text-[10px] font-mono font-bold border ${getPriorityBadge(lead.priority)}`}>
                    {lead.priority} PRIORITY
                  </span>
                  <span className="font-bold text-slate-100 text-sm">{lead.title}</span>
                </div>

                <div className="flex items-center space-x-2 shrink-0">
                  {getStatusBadge(lead.status)}
                  <span className="text-[10px] font-mono text-slate-500">ID: {lead.lead_id}</span>
                </div>
              </div>

              {/* Summary and Explanation */}
              <div className="space-y-2">
                <p className="text-slate-300 text-xs leading-relaxed font-sans">{lead.summary}</p>

                {/* Structured Evidence-Grounded Facts vs Inferences */}
                {((lead.directly_established_facts && lead.directly_established_facts.length > 0) ||
                  (lead.inferences && lead.inferences.length > 0) ||
                  (lead.unknowns_and_limitations && lead.unknowns_and_limitations.length > 0) ||
                  (lead.alternative_explanations && lead.alternative_explanations.length > 0)) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 font-mono text-xs">
                    {lead.directly_established_facts && lead.directly_established_facts.length > 0 && (
                      <div className="bg-emerald-950/20 border border-emerald-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-emerald-400 font-bold uppercase block mb-1">
                          ✓ Directly Established Facts:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {lead.directly_established_facts.map((f, i) => (
                            <li key={i}>{f}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {lead.inferences && lead.inferences.length > 0 && (
                      <div className="bg-amber-950/20 border border-amber-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-amber-400 font-bold uppercase block mb-1">
                          ? Suspected / Inferred Activity:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {lead.inferences.map((inf, i) => (
                            <li key={i}>{inf}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {lead.unknowns_and_limitations && lead.unknowns_and_limitations.length > 0 && (
                      <div className="bg-rose-950/20 border border-rose-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-rose-400 font-bold uppercase block mb-1">
                          ⚠ What Remains Unknown / Limitations:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {lead.unknowns_and_limitations.map((u, i) => (
                            <li key={i}>{u}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {lead.alternative_explanations && lead.alternative_explanations.length > 0 && (
                      <div className="bg-blue-950/20 border border-blue-900/40 p-2.5 rounded-lg">
                        <span className="text-[10px] text-blue-400 font-bold uppercase block mb-1">
                          ℹ Alternative Explanations:
                        </span>
                        <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                          {lead.alternative_explanations.map((alt, i) => (
                            <li key={i}>{alt}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {/* Reasoning Factors */}
                {lead.reasoning_factors && lead.reasoning_factors.length > 0 && (
                  <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800 space-y-1.5 font-mono text-xs">
                    <span className="text-[10px] text-cyan-400 uppercase font-bold flex items-center gap-1">
                      <Sparkles className="w-3 h-3 text-cyan-400" />
                      Transparent Reasoning & Priority Scoring Factors
                    </span>
                    <ul className="space-y-1 text-slate-300 text-[11px] list-disc list-inside">
                      {lead.reasoning_factors.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Recommended Next Actions */}
                {lead.recommended_next_action && lead.recommended_next_action.length > 0 && (
                  <div className="bg-slate-900/40 p-3 rounded-lg border border-slate-800/80 space-y-1 font-mono text-xs">
                    <span className="text-[10px] text-emerald-400 uppercase font-bold">Recommended Investigative Next Actions:</span>
                    <ul className="space-y-0.5 text-slate-400 text-[11px]">
                      {lead.recommended_next_action.map((act, i) => (
                        <li key={i} className="flex items-center space-x-1.5">
                          <ArrowRight className="w-3 h-3 text-emerald-400 shrink-0" />
                          <span>{act}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              {/* Supporting Evidence Provenance */}
              {supportingEv.length > 0 && (
                <div className="space-y-1.5 pt-2 border-t border-slate-900 font-mono text-xs">
                  <span className="text-[10px] text-slate-500 uppercase font-bold flex items-center gap-1">
                    <Tag className="w-3 h-3 text-cyan-400" />
                    Supporting Evidence Provenance
                  </span>
                  <div className="flex flex-wrap gap-2">
                    {supportingEv.map((ev, i) => (
                      <span key={i} className="px-2 py-1 bg-slate-900 border border-slate-800 text-emerald-400 rounded text-[11px] font-bold">
                        {typeof ev === 'object' ? (ev.file_name || JSON.stringify(ev)) : String(ev)}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {/* Legal Disclaimer */}
              {lead.disclaimer && (
                <div className="text-[10px] text-slate-500 italic bg-slate-950 p-2 rounded border border-slate-900">
                  {lead.disclaimer}
                </div>
              )}

              {/* Review Actions if Pending */}
              {isPending && (
                <div className="pt-3 border-t border-slate-900 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 font-mono text-xs">
                  <div className="flex-1">
                    <input
                      type="text"
                      placeholder="Optional review notes or justification..."
                      value={reviewNotes}
                      onChange={(e) => setReviewNotes(e.target.value)}
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 text-xs focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div className="flex items-center space-x-2 shrink-0">
                    {canApproveOrReject ? (
                      <>
                        <button
                          onClick={() => handleAction(lead.lead_id, 'APPROVE')}
                          disabled={isActing}
                          className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold rounded-lg transition flex items-center space-x-1"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Approve Lead</span>
                        </button>

                        <button
                          onClick={() => handleAction(lead.lead_id, 'REQUEST_ANALYSIS')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition flex items-center space-x-1"
                        >
                          <HelpCircle className="w-3.5 h-3.5" />
                          <span>Request Analysis</span>
                        </button>

                        <button
                          onClick={() => handleAction(lead.lead_id, 'REJECT')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-rose-950/80 hover:bg-rose-900 text-rose-300 rounded-lg border border-rose-800 transition flex items-center space-x-1"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          <span>Reject</span>
                        </button>
                      </>
                    ) : (
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleAction(lead.lead_id, 'REQUEST_ANALYSIS')}
                          disabled={isActing}
                          className="px-3 py-1.5 bg-purple-900/80 hover:bg-purple-800 text-purple-200 rounded-lg border border-purple-700 transition flex items-center space-x-1"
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
