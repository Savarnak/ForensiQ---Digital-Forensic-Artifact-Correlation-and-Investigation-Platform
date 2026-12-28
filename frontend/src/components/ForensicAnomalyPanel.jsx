import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  AlertTriangle, CheckCircle2, ChevronRight, X, RefreshCw, Lock
} from 'lucide-react';
import { fetchAnomalies, reviewAnomaly } from '../services/api';
import { buildAnomalyExplanation } from '../utils/investigationExplainer';
import { isBenchmarkCaseObj } from '../utils/visualIntelligence';
import { useAuth } from '../context/AuthContext';

export default function ForensicAnomalyPanel({ activeCase, evidenceList = [], onOpenEvidence, isTechnicalView = false }) {
  const { currentUser } = useAuth();
  const isReadOnlyBenchmark = isBenchmarkCaseObj(activeCase) && currentUser?.role !== 'ADMIN';
  const [anomalies, setAnomalies] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [loadError, setLoadError] = useState(null);
  const [selectedAnomaly, setSelectedAnomaly] = useState(null);
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedStatus, setSelectedStatus] = useState('ALL');
  const [reviewAction, setReviewAction] = useState('CONFIRM_OBSERVATION');
  const [reviewNotes, setReviewNotes] = useState('');
  const [isSubmittingReview, setIsSubmittingReview] = useState(false);
  const [reviewError, setReviewError] = useState(null);
  const reqGenRef = useRef(0);
  const abortRef = useRef(null);

  const caseId = activeCase?.id || activeCase?.case_id;

  const loadAnomalies = async () => {
    if (!caseId) return;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    reqGenRef.current += 1;
    const gen = reqGenRef.current;
    setIsLoading(true);
    setLoadError(null);
    setReviewError(null);

    try {
      const data = await fetchAnomalies(caseId, { signal: controller.signal });
      if (gen === reqGenRef.current && !controller.signal.aborted && data) {
        const list = Array.isArray(data.anomalies) ? data.anomalies : [];
        setAnomalies(list);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || controller.signal.aborted) return;
      console.error('Failed to load anomalies:', err);
      if (gen === reqGenRef.current) {
        setLoadError(err?.message || 'Failed to load anomalies from backend.');
      }
    } finally {
      if (gen === reqGenRef.current && !controller.signal.aborted) {
        setIsLoading(false);
      }
    }
  };

  useEffect(() => {
    setAnomalies([]);
    setSelectedAnomaly(null);
    setSelectedCategory('ALL');
    setSelectedSeverity('ALL');
    setSelectedStatus('ALL');
    setLoadError(null);
    setReviewError(null);
    loadAnomalies();
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, [caseId]);

  const handleReviewSubmit = async (e) => {
    e.preventDefault();
    if (!selectedAnomaly || !caseId) return;
    setIsSubmittingReview(true);
    setReviewError(null);
    try {
      await reviewAnomaly(caseId, selectedAnomaly.anomaly_id, reviewAction, reviewNotes);
      setReviewNotes('');
      await loadAnomalies();
      setSelectedAnomaly(null);
    } catch (err) {
      console.error('Failed to submit review:', err);
      setReviewError(err?.message || 'Review submission denied or failed.');
    } finally {
      setIsSubmittingReview(false);
    }
  };

  const availableCategories = useMemo(() => {
    const s = new Set(anomalies.map((a) => a.anomaly_category).filter(Boolean));
    return ['ALL', ...Array.from(s).sort()];
  }, [anomalies]);

  const availableStatuses = useMemo(() => {
    const s = new Set(anomalies.map((a) => a.verification_status).filter(Boolean));
    return ['ALL', ...Array.from(s).sort()];
  }, [anomalies]);

  const filtered = anomalies.filter((a) => {
    const catMatch = selectedCategory === 'ALL' || a.anomaly_category === selectedCategory;
    const sevMatch = selectedSeverity === 'ALL' || a.severity === selectedSeverity;
    const statusMatch = selectedStatus === 'ALL' || a.verification_status === selectedStatus;
    return catMatch && sevMatch && statusMatch;
  });

  const isParserLimitation = (anom) =>
    anom.record_kind === 'PARSER_LIMITATION' ||
    String(anom.anomaly_category || '').toUpperCase() === 'PARTIAL_PARSER_COVERAGE';

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-6 space-y-6 shadow-xl min-w-0 max-w-full overflow-hidden">
      {/* 1. Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="min-w-0">
          <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0" />
            <span>Explainable Forensic Anomaly Detection</span>
          </h2>
          <p className="text-xs text-slate-400 font-sans mt-0.5 break-words">
            Evidence-backed unusual observations and parser coverage limits identified without premature malicious conclusions • Case: {activeCase?.case_number || caseId}
          </p>
        </div>

        <button
          onClick={loadAnomalies}
          disabled={isLoading}
          className="text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-3 py-1.5 rounded-lg transition flex items-center gap-1.5 shrink-0 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh Anomalies ({anomalies.length})</span>
        </button>
      </div>

      {/* 2. Controls & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-950/60 p-3 rounded-xl border border-slate-800">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-mono text-slate-400 uppercase">Category:</span>
          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded px-2.5 py-1 font-mono focus:outline-none focus:border-cyan-600"
          >
            {availableCategories.map((c) => (
              <option key={c} value={c}>
                {c === 'ALL' ? 'All Categories' : c.replace(/_/g, ' ')}
              </option>
            ))}
          </select>

          <span className="text-[11px] font-mono text-slate-400 uppercase ml-1">Severity:</span>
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

          <span className="text-[11px] font-mono text-slate-400 uppercase ml-1">Status:</span>
          <select
            value={selectedStatus}
            onChange={(e) => setSelectedStatus(e.target.value)}
            className="bg-slate-900 border border-slate-800 text-slate-200 text-xs rounded px-2.5 py-1 font-mono focus:outline-none focus:border-cyan-600"
          >
            {availableStatuses.map((s) => (
              <option key={s} value={s}>
                {s === 'ALL' ? 'All Statuses' : s.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
        </div>

        <span className="text-xs font-mono text-slate-400">
          SHOWING {filtered.length} OF {anomalies.length} ANOMALIES
        </span>
      </div>

      {/* Top-Level Error Banner */}
      {loadError && (
        <div className="bg-rose-950/50 border border-rose-800 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div className="flex items-start gap-2 text-rose-200 min-w-0">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div className="min-w-0">
              <div className="font-mono font-bold uppercase text-rose-300">Failed to Load Anomalies</div>
              <div className="font-mono text-[11px] text-rose-200/80 break-all">{loadError}</div>
            </div>
          </div>
          <button
            onClick={loadAnomalies}
            disabled={isLoading}
            className="px-3 py-1.5 bg-rose-900/60 hover:bg-rose-800/80 border border-rose-700 text-rose-100 rounded-lg font-mono text-[11px] shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {/* 3. Anomalies List */}
      {isLoading ? (
        <div className="p-10 text-center bg-slate-950/40 rounded-xl border border-slate-800 space-y-3">
          <div className="w-7 h-7 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin mx-auto" />
          <div className="text-xs font-mono text-slate-300 uppercase tracking-wider">Loading Case Anomalies...</div>
          <p className="text-[11px] text-slate-500 font-sans">
            Retrieving explainable anomaly records for {activeCase?.case_number || caseId}.
          </p>
        </div>
      ) : filtered.length === 0 ? (
        <div className="p-8 text-center bg-slate-950/40 rounded-xl border border-slate-800 space-y-2">
          <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
          <h4 className="text-xs font-bold text-slate-300 font-mono uppercase">
            {loadError ? 'Anomalies Unavailable' : anomalies.length === 0 ? 'No Anomalies Recorded For This Case' : 'No Anomalies Match Selected Filters'}
          </h4>
          <p className="text-xs text-slate-500 font-sans">
            {loadError
              ? 'Use the Retry button above to request anomalies again.'
              : anomalies.length === 0
              ? 'No persisted anomaly observations or deviations were returned by the backend for this case.'
              : 'Adjust the category, severity, or status filter to view all recorded anomalies.'}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((anom) => {
            const parserLimit = isParserLimitation(anom);
            return (
              <div
                key={anom.anomaly_id}
                onClick={() => {
                  setReviewError(null);
                  setSelectedAnomaly(anom);
                }}
                className={`bg-slate-950/70 border p-4 rounded-xl cursor-pointer transition flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs font-mono min-w-0 overflow-hidden ${
                  parserLimit
                    ? 'border-orange-900/60 hover:border-orange-500/60'
                    : 'border-slate-800 hover:border-amber-500/50'
                }`}
              >
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      anom.severity === 'HIGH' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                      anom.severity === 'MEDIUM' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                      'bg-blue-950 text-blue-300 border border-blue-800'
                    }`}>
                      {anom.severity} SEVERITY
                    </span>
                    <span className={`text-[10px] px-2 py-0.5 rounded border font-bold ${
                      parserLimit
                        ? 'bg-orange-950/70 text-orange-300 border-orange-800'
                        : 'bg-cyan-950/60 text-cyan-300 border-cyan-800'
                    }`}>
                      {parserLimit ? 'PARSER COVERAGE LIMITATION' : 'UNUSUAL ARTIFACT CHARACTERISTIC'}
                    </span>
                    {isTechnicalView && (
                      <span className="text-slate-400 text-[10px] bg-slate-900 border border-slate-800 px-2 py-0.5 rounded">
                        {anom.anomaly_category}
                      </span>
                    )}
                    <span className={`text-[10px] px-2 py-0.5 rounded ${
                      anom.verification_status === 'CONFIRMED_OBSERVATION' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                      anom.verification_status === 'REJECTED' ? 'bg-red-950 text-red-300 border border-red-800' :
                      'bg-slate-900 text-slate-400 border border-slate-800'
                    }`}>
                      {String(anom.verification_status || 'PENDING_REVIEW').replace(/_/g, ' ')}
                    </span>
                  </div>

                  <h3 className="text-slate-100 font-bold text-sm font-sans break-words">
                    {anom.title}
                  </h3>
                  <p className="text-slate-300 text-xs font-sans leading-relaxed break-words">
                    {anom.plain_english_explanation || anom.explanation}
                  </p>
                </div>

                <div className="text-left md:text-right shrink-0 flex items-center gap-2 max-w-full">
                  <div className="text-[11px] text-slate-500 min-w-0">
                    <div className="text-slate-400 font-bold break-all">
                      {anom.source_filename || (anom.evidence_ids?.length ? `${anom.evidence_ids.length} Evidence Ref(s)` : 'Case Record')}
                    </div>
                    <div className="break-all">{anom.exact_source_line || anom.anomaly_id}</div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-600 shrink-0" />
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* 4. Explainability Detail & Review Modal */}
      {selectedAnomaly && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-3xl w-full p-6 space-y-4 shadow-2xl relative max-h-[90vh] overflow-y-auto min-w-0">
            <button
              onClick={() => setSelectedAnomaly(null)}
              className="absolute right-4 top-4 p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-3 pr-8">
              <div className="bg-amber-950 p-2.5 rounded-xl border border-amber-800 text-amber-400 shrink-0">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <div className="min-w-0">
                <span className="text-[10px] font-mono uppercase tracking-wider text-amber-400 font-bold">
                  {isParserLimitation(selectedAnomaly) ? 'Parser Coverage Limitation' : 'Explainable Anomaly Breakdown'}
                </span>
                <h3 className="text-base font-bold text-slate-100 font-sans break-words">
                  {selectedAnomaly.title}
                </h3>
              </div>
            </div>

            {/* Plain-English Anomaly Breakdown */}
            {(() => {
              const ex = buildAnomalyExplanation(selectedAnomaly, { evidenceList });
              return (
                <div className="space-y-3 text-xs">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1 min-w-0">
                      <span className="text-[10px] font-mono text-amber-400 uppercase font-bold block">1. What Was Unusual?</span>
                      <p className="text-slate-200 font-sans text-xs leading-relaxed break-words">{ex.whatWasUnusual}</p>
                    </div>
                    <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1 min-w-0">
                      <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">2. How Was It Detected?</span>
                      <p className="text-slate-200 font-sans text-xs leading-relaxed break-words">{ex.howDetected}</p>
                    </div>
                    <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1 min-w-0">
                      <span className="text-[10px] font-mono text-blue-300 uppercase font-bold block">3. Possible Legitimate Explanations</span>
                      <p className="text-slate-300 font-sans text-xs leading-relaxed break-words">{ex.legitimateExplanations}</p>
                    </div>
                    <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1 min-w-0">
                      <span className="text-[10px] font-mono text-emerald-400 uppercase font-bold block">4. Recommended Verification Steps</span>
                      <p className="text-slate-200 font-sans text-xs leading-relaxed break-words">{ex.recommendedSteps}</p>
                    </div>
                  </div>

                  <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-2 text-xs font-mono min-w-0">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="text-[10px] text-slate-400 uppercase font-bold">5. Supporting Evidence</span>
                      <span className="text-[10px] text-slate-500 font-sans break-words">{ex.severityRationale}</span>
                    </div>
                    {ex.supportingEvidence.length > 0 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {ex.supportingEvidence.map((ev, i) => (
                          <button
                            key={i}
                            type="button"
                            onClick={() => {
                              if (onOpenEvidence) {
                                const target = ev.evidenceId || ev.fileName;
                                setSelectedAnomaly(null);
                                onOpenEvidence(target);
                              }
                            }}
                            className="px-2 py-1 bg-slate-900 border border-slate-700 hover:border-cyan-500 text-cyan-300 rounded text-[11px] break-all text-left"
                          >
                            {ev.fileName}
                          </button>
                        ))}
                      </div>
                    ) : (
                      <div className="text-slate-400 text-[11px]">No linked evidence artifact recorded.</div>
                    )}
                    {isTechnicalView && (selectedAnomaly.supporting_observation || selectedAnomaly.anomaly_id) && (
                      <div className="bg-slate-900 p-2 rounded border border-slate-800 text-slate-400 text-[10px] break-all">
                        ID: {selectedAnomaly.anomaly_id} • Category: {selectedAnomaly.anomaly_category}
                        {selectedAnomaly.supporting_observation ? ` • ${selectedAnomaly.supporting_observation}` : ''}
                      </div>
                    )}
                  </div>
                </div>
              );
            })()}

            {reviewError && (
              <div className="bg-rose-950/70 border border-rose-800 rounded p-2.5 text-rose-300 text-xs font-mono break-words">
                {reviewError}
              </div>
            )}

            {/* Human Review Form — Disabled on Read-Only Benchmark Cases for Non-Admins */}
            {isReadOnlyBenchmark ? (
              <div className="bg-slate-950 p-3 rounded-xl border border-amber-800/60 text-amber-200 text-xs flex items-center gap-2">
                <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                <span>Shared benchmark case (read-only). Administrator authorization is required to update anomaly review status.</span>
              </div>
            ) : (
            <form onSubmit={handleReviewSubmit} className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3 text-xs font-mono">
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
            )}
          </div>
        </div>
      )}
    </div>
  );
}
