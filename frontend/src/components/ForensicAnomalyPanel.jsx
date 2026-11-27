import React, { useState, useEffect } from 'react';
import {
  AlertTriangle, Shield, CheckCircle2, XCircle, Search, Filter,
  HelpCircle, ChevronRight, X, User, ExternalLink, RefreshCw, MessageSquare
} from 'lucide-react';
import { getAccessToken } from '../services/api';

export default function ForensicAnomalyPanel({ activeCase }) {
  const [anomalies, setAnomalies] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [selectedAnomaly, setSelectedAnomaly] = useState(null);
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [reviewAction, setReviewAction] = useState('CONFIRM_OBSERVATION');
  const [reviewNotes, setReviewNotes] = useState('');
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);

  const caseId = activeCase?.id || activeCase?.case_id;

  const loadAnomalies = async () => {
    if (!caseId) return;
    setIsLoading(true);
    try {
      const token = getAccessToken() || localStorage.getItem('access_token');
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const res = await fetch(`/api/cases/${caseId}/anomalies`, { headers });
      if (res.ok) {
        const data = await res.json();
        setAnomalies(data.anomalies || []);
      }
    } catch (err) {
      console.error('Failed to load anomalies:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    loadAnomalies();
  }, [caseId]);

  const handleReviewSubmit = async (e) => {
    e.preventDefault();
    if (!selectedAnomaly || !caseId) return;
    setIsSubmittingReview(true);
    try {
      const token = getAccessToken() || localStorage.getItem('access_token');
      const headers = {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {})
      };
      const res = await fetch(`/api/cases/${caseId}/anomalies/${selectedAnomaly.anomaly_id}/review`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ action: reviewAction, notes: reviewNotes })
      });
      if (res.ok) {
        setReviewNotes('');
        await loadAnomalies();
        setSelectedAnomaly(null);
      }
    } catch (err) {
      console.error('Failed to submit review:', err);
    } finally {
      setIsSubmittingReview(false);
    }
  };

  const filtered = anomalies.filter(a => {
    const catMatch = selectedCategory === 'ALL' || a.anomaly_category === selectedCategory;
    const sevMatch = selectedSeverity === 'ALL' || a.severity === selectedSeverity;
    return catMatch && sevMatch;
  });

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-6 shadow-xl">
      {/* 1. Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-400" />
            <span>Explainable Forensic Anomaly Detection</span>
          </h2>
          <p className="text-xs text-slate-400 font-sans mt-0.5">
            Evidence-backed activity deviations identified without premature malicious declaration â€¢ Case: {activeCase?.case_number || caseId}
          </p>
        </div>

        <button
          onClick={loadAnomalies}
          disabled={isLoading}
          className="text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-3 py-1.5 rounded-lg transition flex items-center gap-1.5 shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh Anomalies ({anomalies.length})</span>
        </button>
      </div>

      {/* 2. Controls & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-950/60 p-3 rounded-xl border border-slate-850">
        <div className="flex items-center gap-2">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Category:</span>
          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded px-2.5 py-1 font-mono focus:outline-none focus:border-cyan-600"
          >
            <option value="ALL">All Categories</option>
            <option value="AUTHENTICATION">Authentication</option>
            <option value="HARDWARE_PERIPHERAL">Hardware Peripheral</option>
            <option value="NETWORK_ACTIVITY">Network Activity</option>
          </select>

          <span className="text-[11px] font-mono text-slate-400 uppercase ml-2">Severity:</span>
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded px-2.5 py-1 font-mono focus:outline-none focus:border-cyan-600"
          >
            <option value="ALL">All Severities</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>

        <span className="text-xs font-mono text-slate-400">
          SHOWING {filtered.length} OF {anomalies.length} ANOMALIES
        </span>
      </div>

      {/* 3. Anomalies List */}
      {filtered.length === 0 ? (
        <div className="p-8 text-center bg-slate-950/40 rounded-xl border border-slate-850 space-y-2">
          <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase">No Active Anomalies In Filter View</h4>
          <p className="text-xs text-slate-500 font-sans">
            All observed events currently conform to established baseline patterns or selected criteria.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((anom) => (
            <div
              key={anom.anomaly_id}
              onClick={() => setSelectedAnomaly(anom)}
              className="bg-slate-950/70 border border-slate-800 hover:border-amber-500/50 p-4 rounded-xl cursor-pointer transition flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs font-mono"
            >
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    anom.severity === 'HIGH' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                    anom.severity === 'MEDIUM' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                    'bg-blue-950 text-blue-300 border border-blue-800'
                  }`}>
                    {anom.severity} SEVERITY
                  </span>
                  <span className="text-slate-400 text-[11px] bg-slate-900 border border-slate-800 px-2 py-0.5 rounded">
                    {anom.anomaly_category}
                  </span>
                  <span className={`text-[10px] px-2 py-0.5 rounded ${
                    anom.verification_status === 'CONFIRMED_OBSERVATION' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                    anom.verification_status === 'REJECTED' ? 'bg-red-950 text-red-300 border border-red-800' :
                    'bg-slate-900 text-slate-400 border border-slate-800'
                  }`}>
                    STATUS: {anom.verification_status}
                  </span>
                </div>

                <h3 className="text-slate-100 font-bold text-sm font-sans">
                  {anom.title}
                </h3>
                <p className="text-slate-300 text-xs font-sans leading-relaxed">
                  {anom.plain_english_explanation}
                </p>
              </div>

              <div className="text-right shrink-0 flex items-center gap-2">
                <div className="text-[11px] text-slate-500">
                  <div className="text-slate-400 font-bold">{anom.source_filename}</div>
                  <div>{anom.exact_source_line}</div>
                </div>
                <ChevronRight className="w-4 h-4 text-slate-600" />
              </div>
            </div>
          ))}
        </div>
      )}

      {/* 4. Explainability Detail & Review Modal */}
      {selectedAnomaly && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full p-6 space-y-4 shadow-2xl relative max-h-[90vh] overflow-y-auto">
            <button
              onClick={() => setSelectedAnomaly(null)}
              className="absolute right-4 top-4 p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-3">
              <div className="bg-amber-950 p-2.5 rounded-xl border border-amber-800 text-amber-400">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase tracking-wider text-amber-400 font-bold">
                  Explainable Anomaly Breakdown
                </span>
                <h3 className="text-base font-bold text-slate-100 font-sans">
                  {selectedAnomaly.title}
                </h3>
              </div>
            </div>

            {/* 7-Point Explainability Breakdown */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">1. What Happened?</span>
                <p className="text-slate-200 font-sans text-xs">{selectedAnomaly.what_happened}</p>
              </div>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">2. Where Was It Observed?</span>
                <p className="text-slate-200 font-sans text-xs">{selectedAnomaly.where_observed}</p>
              </div>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">3. Why Was It Flagged?</span>
                <p className="text-slate-200 font-sans text-xs">{selectedAnomaly.why_flagged}</p>
              </div>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">4. Severity Rationale ({selectedAnomaly.severity})</span>
                <p className="text-slate-200 font-sans text-xs">{selectedAnomaly.severity_criteria}</p>
              </div>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">5. Directly Known vs Uncertain</span>
                <p className="text-slate-300 font-sans text-xs"><strong>Known:</strong> {selectedAnomaly.what_is_known}</p>
                <p className="text-amber-300/90 font-sans text-xs mt-1"><strong>Uncertain:</strong> {selectedAnomaly.what_remains_uncertain}</p>
              </div>
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase font-bold block">6. Recommended Next Action</span>
                <p className="text-cyan-300 font-sans text-xs">{selectedAnomaly.recommended_action}</p>
              </div>
            </div>

            {/* Exact Evidence Citation */}
            <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1 text-xs font-mono">
              <span className="text-[10px] text-slate-500 uppercase font-bold block">Supporting Evidence Observation:</span>
              <div className="bg-slate-900 p-2.5 rounded border border-slate-800 text-slate-300 text-[11px]">
                {selectedAnomaly.supporting_observation}
              </div>
            </div>

            {/* Human Review Form */}
            <form onSubmit={handleReviewSubmit} className="bg-slate-950 p-4 rounded-xl border border-slate-850 space-y-3 text-xs font-mono">
              <span className="text-[11px] font-bold text-slate-200 block uppercase">
                Human Investigator Review Action
              </span>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Select Action:</label>
                  <select
                    value={reviewAction}
                    onChange={(e) => setReviewAction(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 text-slate-200 rounded p-2 focus:outline-none focus:border-cyan-600"
                  >
                    <option value="CONFIRM_OBSERVATION">Confirm Observation (Evidence Verified)</option>
                    <option value="MARK_FOR_INVESTIGATION">Mark for Further Investigation</option>
                    <option value="REQUEST_ADDITIONAL_EVIDENCE">Request Additional Evidence</option>
                    <option value="REJECT_UNSUPPORTED">Reject (False Positive / Unsupported)</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Review Notes / Rationalization:</label>
                  <input
                    type="text"
                    placeholder="Enter investigator rationale..."
                    value={reviewNotes}
                    onChange={(e) => setReviewNotes(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 text-slate-200 rounded p-2 focus:outline-none focus:border-cyan-600"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setSelectedAnomaly(null)}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmittingReview}
                  className="px-4 py-1.5 bg-cyan-700 hover:bg-cyan-600 text-white font-bold rounded transition disabled:opacity-50"
                >
                  {isSubmittingReview ? 'Submitting...' : 'Commit Review Decision'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
