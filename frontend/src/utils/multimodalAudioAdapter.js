/**
 * M8C.7G — Pure helper utilities for MultimodalAudioPanel.
 * Keeps cross-recording seek guards, response indexing, support summaries,
 * and transient labeling strictly testable without requiring React/jsdom.
 */

export function buildObservationIndex(result) {
  const index = {};
  if (!result || typeof result !== 'object') return index;
  for (const rt of result.audio_relative_timelines || []) {
    for (const ev of rt?.events || []) {
      if (ev?.event_id) {
        index[ev.event_id] = ev;
      }
    }
  }
  for (const ev of result.audio_absolute_timeline_events || []) {
    if (ev?.event_id) {
      index[ev.event_id] = ev;
    }
  }
  return index;
}

/**
 * Resolves a safe seek target ONLY when the observation belongs to the exact
 * currently loaded `(evidenceId, analysisId)`. Prevents accidentally seeking
 * an unrelated audio recording.
 */
export function resolveSafeSeekTarget(obsById, obsId, activeEvidenceId, activeAnalysisId) {
  if (!obsById || !obsId || !activeEvidenceId || !activeAnalysisId) {
    return { allowed: false, reason: 'MISSING_CONTEXT', offsetSec: null };
  }
  const ev = obsById[obsId];
  if (!ev) {
    return { allowed: false, reason: 'OBSERVATION_NOT_FOUND', offsetSec: null };
  }
  if (ev.evidence_id !== activeEvidenceId || ev.audio_analysis_id !== activeAnalysisId) {
    return {
      allowed: false,
      reason: 'CROSS_RECORDING_OR_ANALYSIS_MISMATCH',
      offsetSec: null,
      targetEvidenceId: ev.evidence_id,
      targetAnalysisId: ev.audio_analysis_id,
    };
  }
  if (typeof ev.start_offset_sec !== 'number' || !Number.isFinite(ev.start_offset_sec) || ev.start_offset_sec < 0) {
    return { allowed: false, reason: 'INVALID_OFFSET', offsetSec: null };
  }
  return { allowed: true, reason: 'OK', offsetSec: ev.start_offset_sec, observation: ev };
}

export function formatLeadSupportSummary(lead) {
  const s = lead?.support_summary || {};
  return {
    evidenceRecords: Number(s.evidence_record_count ?? 0),
    knownUniqueHashes: Number(s.known_unique_content_count ?? 0),
    unknownHashEvidence: Number(s.unknown_hash_evidence_count ?? 0),
    observations: Number(s.observation_count ?? 0),
  };
}

export function summarizeMultimodalState({ capabilities, result, error, loading }) {
  const featureEnabled = Boolean(capabilities?.audio_investigation_integration_enabled);
  if (!featureEnabled) return { mode: 'FEATURE_DISABLED', transient: true };
  if (loading) return { mode: 'LOADING', transient: true };
  if (error) return { mode: 'ERROR', transient: true, error };
  if (!result) return { mode: 'IDLE', transient: true };
  const leadCount = (result.audio_candidate_leads || []).length;
  const corrCount = (result.audio_candidate_correlations || []).length;
  const hasPartial = (result.observation_summaries || []).some((s) => s.analysis_status === 'PARTIAL');
  return {
    mode: leadCount === 0 && corrCount === 0 ? 'EMPTY' : 'READY',
    transient: Boolean(result.transient !== false),
    hasPartial,
    missingModalities: result.missing_modalities || [],
    leadCount,
    corrCount,
    timelineCount: (result.audio_relative_timelines || []).length,
  };
}
