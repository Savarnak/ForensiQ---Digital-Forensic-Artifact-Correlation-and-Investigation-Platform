import React, { useState } from 'react';
import { Link2, CheckCircle2, XCircle, HelpCircle, ShieldAlert } from 'lucide-react';
import { reviewAudioCorrelation } from '../../services/api';

const STATUS_BADGE = {
  PENDING_REVIEW: 'bg-slate-800 text-slate-300 border-slate-700',
  CONFIRMED: 'bg-emerald-950 text-emerald-300 border-emerald-700',
  DISMISSED: 'bg-rose-950 text-rose-300 border-rose-700',
  NEEDS_VERIFICATION: 'bg-amber-950 text-amber-300 border-amber-700',
};

export default function AudioCorrelationPanel({ correlations = [], onCorrelationUpdated }) {
  const [busyId, setBusyId] = useState(null);
  const [notes, setNotes] = useState({});

  const submitReview = async (id, status) => {
    setBusyId(id);
    try {
      const updated = await reviewAudioCorrelation(id, status, notes[id] || '');
      onCorrelationUpdated?.(updated);
    } catch (err) {
      console.error('Correlation review failed:', err);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
          <Link2 className="w-3.5 h-3.5 text-cyan-400" />
          Cross-Evidence Correlations ({correlations.length})
        </h4>
      </div>

      <div className="flex items-start gap-2 text-[11px] bg-slate-950 border border-slate-800 text-slate-300 rounded p-2.5">
        <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          Timestamp or keyword matches do <strong>not</strong> prove causation or identity. Every candidate
          correlation requires investigator-in-the-loop verification.
        </span>
      </div>

      {correlations.length === 0 ? (
        <div className="p-4 bg-slate-950 border border-dashed border-slate-800 rounded text-center text-xs text-slate-500">
          No cross-evidence correlations generated yet. Upload transcripts or related case documents/logs to correlate.
        </div>
      ) : (
        <div className="space-y-3">
          {correlations.map((c) => (
            <div key={c.id} className="p-3.5 bg-slate-950 border border-slate-800 rounded space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300">
                    {c.correlation_method}
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">
                    conf: {Math.round((c.confidence || 0) * 100)}%
                  </span>
                </div>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${STATUS_BADGE[c.verification_status] || STATUS_BADGE.PENDING_REVIEW}`}>
                  {c.verification_status}
                </span>
              </div>

              <p className="text-xs text-slate-200 leading-relaxed select-text">{c.summary}</p>

              <div className="text-[10px] font-mono text-slate-400 flex flex-wrap gap-3">
                <span>Source: {c.supporting_data?.source_file_name || c.source_evidence_id}</span>
                {c.target_evidence_id && (
                  <span>Target: {c.supporting_data?.target_file_name || c.target_evidence_id}</span>
                )}
                {c.reviewed_by && <span>Reviewed by: {c.reviewed_by}</span>}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-900">
                <input
                  type="text"
                  value={notes[c.id] ?? c.reviewer_notes ?? ''}
                  onChange={(e) => setNotes((prev) => ({ ...prev, [c.id]: e.target.value }))}
                  placeholder="Optional verification note..."
                  className="flex-1 min-w-[160px] bg-slate-900 border border-slate-800 rounded px-2 py-1 text-[11px] text-slate-200"
                />
                <button
                  disabled={busyId === c.id}
                  onClick={() => submitReview(c.id, 'CONFIRMED')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-emerald-950 hover:bg-emerald-900 text-emerald-300 border border-emerald-700"
                >
                  <CheckCircle2 className="w-3 h-3" /> Confirm
                </button>
                <button
                  disabled={busyId === c.id}
                  onClick={() => submitReview(c.id, 'NEEDS_VERIFICATION')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-amber-950 hover:bg-amber-900 text-amber-300 border border-amber-700"
                >
                  <HelpCircle className="w-3 h-3" /> Verify
                </button>
                <button
                  disabled={busyId === c.id}
                  onClick={() => submitReview(c.id, 'DISMISSED')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-rose-950 hover:bg-rose-900 text-rose-300 border border-rose-700"
                >
                  <XCircle className="w-3 h-3" /> Dismiss
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
