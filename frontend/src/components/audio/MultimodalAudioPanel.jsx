import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Clock, GitMerge, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  fetchMultimodalAudioCapabilities,
  runMultimodalAudioInvestigation,
} from '../../services/api';
import {
  buildObservationIndex,
  formatLeadSupportSummary,
  resolveSafeSeekTarget,
} from '../../utils/multimodalAudioAdapter';

/**
 * M8C.7F — Read-only transient Multimodal Audio Investigation panel.
 * Reuses persisted audio analysis outputs only (no new Whisper/AST/Community-1 inference).
 * Does NOT persist canonical entities, relationships, findings, or leads.
 */
export default function MultimodalAudioPanel({
  caseId,
  evidenceId,
  analysisId,
  analysisStatus,
  onSeek,
}) {
  const [capabilities, setCapabilities] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [view, setView] = useState('leads');
  const reqGenRef = useRef(0);
  const abortRef = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchMultimodalAudioCapabilities({ signal: controller.signal })
      .then(setCapabilities)
      .catch(() => setCapabilities({ audio_investigation_integration_enabled: false }));
    return () => controller.abort();
  }, []);

  // Reset transient state & cancel in-flight requests whenever case or selected analysis changes
  useEffect(() => {
    reqGenRef.current += 1;
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setResult(null);
    setError(null);
    setLoading(false);
  }, [caseId, evidenceId, analysisId]);

  const featureEnabled = Boolean(capabilities?.audio_investigation_integration_enabled);

  const handleRun = async () => {
    if (!caseId || !evidenceId || !analysisId || !featureEnabled) return;
    if (abortRef.current) abortRef.current.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const myGen = reqGenRef.current + 1;
    reqGenRef.current = myGen;
    setLoading(true);
    setError(null);
    try {
      const data = await runMultimodalAudioInvestigation(
        caseId,
        [{ evidence_id: evidenceId, analysis_id: analysisId }],
        { signal: controller.signal }
      );
      if (reqGenRef.current === myGen) {
        setResult(data);
      }
    } catch (err) {
      if (err?.name !== 'AbortError' && reqGenRef.current === myGen) {
        setError(err.message || 'Multimodal investigation failed.');
      }
    } finally {
      if (reqGenRef.current === myGen) {
        setLoading(false);
      }
    }
  };

  const obsById = buildObservationIndex(result);

  const seekToObs = (obsId) => {
    const target = resolveSafeSeekTarget(obsById, obsId, evidenceId, analysisId);
    if (target.allowed && typeof onSeek === 'function') {
      onSeek(target.offsetSec);
    } else if (!target.allowed) {
      setError(`Seek unavailable (${target.reason}): open the matching evidence and analysis to replay.`);
    }
  };

  return (
    <div className="space-y-4 rounded border border-slate-800 bg-slate-950/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h4 className="text-sm font-semibold text-slate-100">
            Multimodal Candidate Intelligence (Transient — Read-Only)
          </h4>
          <p className="text-xs text-slate-400">
            Reuses persisted audio analysis results only. Does not trigger new AI inference or persist canonical leads/graph edges.
          </p>
        </div>
        <button
          onClick={handleRun}
          disabled={!featureEnabled || loading || !evidenceId || !analysisId}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono border border-cyan-500/40 bg-cyan-950/40 text-cyan-200 disabled:opacity-40"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          {loading ? 'Running...' : 'Run Multimodal Investigation'}
        </button>
      </div>

      <div className="flex flex-wrap gap-3 text-xs font-mono text-slate-400">
        <span>Evidence: <span className="text-slate-200">{evidenceId || 'none'}</span></span>
        <span>Analysis: <span className="text-slate-200">{analysisId || 'none'}</span></span>
        <span>Status: <span className="text-slate-200">{analysisStatus || 'UNKNOWN'}</span></span>
      </div>

      {!featureEnabled && (
        <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            Multimodal audio investigation integration is disabled on the server (<code>AUDIO_INVESTIGATION_INTEGRATION_ENABLED=false</code>).
          </span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-2 rounded border border-rose-500/30 bg-rose-950/20 p-3 text-xs text-rose-200">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <div className="space-y-3">
          <div className="text-[11px] font-mono text-amber-300/90 border border-amber-500/20 bg-amber-950/10 rounded px-2.5 py-1.5">
            TRANSIENT_NON_PERSISTED — Outputs are unverified investigation aids cleared on page refresh.
          </div>

          {(result.observation_summaries || []).map((sum) => (
            <div
              key={`${sum.evidence_id}:${sum.analysis_id}`}
              className="text-[11px] font-mono rounded border border-slate-800 bg-slate-900/40 px-2.5 py-1.5 text-slate-300 flex flex-wrap gap-3"
            >
              <span>Analysis status: <span className="text-cyan-300">{sum.analysis_status}</span></span>
              <span>Observations: {sum.observation_count}</span>
              {(sum.missing_modalities || []).length > 0 && (
                <span className="text-amber-300">Missing/incomplete modalities: {sum.missing_modalities.join(', ')}</span>
              )}
              {sum.observation_count === 0 && (
                <span className="text-slate-400">
                  No structured chunk/window observations available for this persisted analysis (legacy or unsegmented partial output).
                </span>
              )}
            </div>
          ))}

          <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
            {[
              ['leads', `Candidate Leads (${result.audio_candidate_leads?.length || 0})`],
              ['correlations', `Candidate Correlations (${result.audio_candidate_correlations?.length || 0})`],
              ['timelines', `Relative Timelines (${result.audio_relative_timelines?.length || 0})`],
            ].map(([id, label]) => (
              <button
                key={id}
                onClick={() => setView(id)}
                className={`px-2.5 py-1 rounded text-xs font-mono border ${
                  view === id
                    ? 'bg-slate-800 text-cyan-300 border-cyan-500/50'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {view === 'leads' && (
            <div className="space-y-2">
              {(result.audio_candidate_leads || []).length === 0 ? (
                <p className="text-xs text-slate-400">No candidate leads generated for this analysis.</p>
              ) : (
                result.audio_candidate_leads.map((lead) => (
                  <div key={lead.lead_id} className="rounded border border-slate-800 bg-slate-900/60 p-3 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-100">{lead.title}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-amber-950/60 text-amber-200 border border-amber-500/30">
                        {lead.review_status} · {lead.lead_category}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">{lead.explanation}</p>
                    <div className="text-[11px] font-mono text-slate-400 flex flex-wrap gap-3">
                      {(() => {
                        const sup = formatLeadSupportSummary(lead);
                        return (
                          <>
                            <span>Evidence records: {sup.evidenceRecords}</span>
                            <span>Known unique hashes: {sup.knownUniqueHashes}</span>
                            <span>Unknown-hash: {sup.unknownHashEvidence}</span>
                          </>
                        );
                      })()}
                    </div>
                    {(lead.supporting_observation_ids || []).length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {lead.supporting_observation_ids.map((obsId) => (
                          <button
                            key={obsId}
                            onClick={() => seekToObs(obsId)}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono border border-cyan-500/30 text-cyan-300 hover:bg-cyan-950/40"
                          >
                            <Play className="w-2.5 h-2.5" /> Seek {obsId.slice(0, 12)}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {view === 'correlations' && (
            <div className="space-y-2">
              {(result.audio_candidate_correlations || []).length === 0 ? (
                <p className="text-xs text-slate-400">No candidate correlations generated.</p>
              ) : (
                result.audio_candidate_correlations.map((c) => (
                  <div key={c.correlation_id} className="rounded border border-slate-800 bg-slate-900/50 p-2.5 text-xs space-y-1">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <GitMerge className="w-3.5 h-3.5 text-cyan-400" />
                      <span className="text-slate-200">{c.correlation_type}</span>
                      <span className="text-slate-400">({c.matching_method})</span>
                      {c.is_duplicate_content && (
                        <span className="px-1.5 py-0.5 rounded bg-amber-950/50 text-amber-200 border border-amber-500/30">
                          {c.source_evidence_id && c.source_evidence_id === c.target_evidence_id
                            ? 'SAME_SOURCE_CONTENT'
                            : 'DUPLICATE_CONTENT'}
                        </span>
                      )}
                    </div>
                    <div className="text-slate-300 font-mono text-[11px]">
                      {c.source_evidence_id} → {c.target_evidence_id || 'intra-recording'}
                      {c.normalized_matching_value ? ` · value: ${c.normalized_matching_value}` : ''}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {view === 'timelines' && (
            <div className="space-y-3">
              {(result.audio_relative_timelines || []).map((rt) => (
                <div key={`${rt.evidence_id}:${rt.audio_analysis_id}`} className="rounded border border-slate-800 bg-slate-900/50 p-3 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
                    <Clock className="w-3.5 h-3.5" />
                    <span>{rt.evidence_id} · {rt.audio_analysis_id} (RECORDING_RELATIVE_ONLY)</span>
                  </div>
                  <div className="space-y-1">
                    {(rt.events || []).map((ev) => (
                      <div key={ev.event_id} className="space-y-1 text-[11px] font-mono border-t border-slate-800/80 pt-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-slate-300">
                            [{ev.start_offset_sec.toFixed(2)}s–{ev.end_offset_sec.toFixed(2)}s] {ev.event_type}
                            {ev.event_label ? ` · ${ev.event_label} (score=${ev.model_score})` : ''}
                            {ev.speaker_label ? ` · ${ev.speaker_label}` : ''}
                            {ev.detected_language ? ` · lang=${ev.detected_language}` : ''}
                          </span>
                          <button
                            onClick={() => onSeek && onSeek(ev.start_offset_sec)}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-slate-700 text-cyan-300 hover:bg-slate-800"
                          >
                            <Play className="w-2.5 h-2.5" /> Seek ({ev.start_offset_sec.toFixed(2)}s)
                          </button>
                        </div>
                        {ev.transcript_text && (
                          <div className="text-xs font-sans text-slate-200 bg-slate-950/70 border border-slate-800 rounded px-2 py-1">
                            {ev.transcript_text}
                          </div>
                        )}
                        <div className="text-[10px] text-slate-500">
                          {ev.verification_status}
                          {ev.source_model ? ` · model=${ev.source_model}` : ''}
                          {ev.source_model_revision ? ` (${ev.source_model_revision})` : ''}
                          {ev.timestamp_status ? ` · ${ev.timestamp_status}` : ''}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
