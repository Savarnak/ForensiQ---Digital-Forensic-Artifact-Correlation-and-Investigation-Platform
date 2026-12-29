/**
 * M8C.6F.7D — Pure backward-compatible adapter for AudioAnalysis AST results,
 * timestamp/score formatting, language hint options, and execution feedback.
 */

export const SUPPORTED_LANGUAGE_OPTIONS = [
  { value: '', label: 'Auto detect' },
  { value: 'en', label: 'English (en)' },
  { value: 'hi', label: 'Hindi (hi)' },
  { value: 'ta', label: 'Tamil (ta)' },
];

export function isFiniteNumber(v) {
  return typeof v === 'number' && Number.isFinite(v);
}

export function formatAudioTimestamp(sec, { showDecimals = false } = {}) {
  if (!isFiniteNumber(sec) || sec < 0) return 'N/A';
  const totalSec = Math.floor(sec);
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  const base = `${m}:${String(s).padStart(2, '0')}`;
  if (!showDecimals) return base;
  const frac = Math.round((sec - totalSec) * 100);
  return frac > 0 ? `${base}.${String(frac).padStart(2, '0')}` : base;
}

export function formatUncalibratedScore(score) {
  if (!isFiniteNumber(score)) return 'N/A';
  return score.toFixed(4);
}

export function readEventScore(ev) {
  if (!ev || typeof ev !== 'object') return null;
  if (isFiniteNumber(ev.score)) return ev.score;
  if (isFiniteNumber(ev.confidence)) return ev.confidence;
  return null;
}

/**
 * Adapts persisted `audio_events` and `signal_metrics.audio_worker_analysis`
 * into separated aggregate events, analysis windows, and seekable timeline events.
 */
export function adaptAstResults(audioEvents = [], signalMetrics = {}) {
  const workerAst = signalMetrics?.audio_worker_analysis?.workers?.ast?.results || null;
  const rawEvents = Array.isArray(audioEvents) ? audioEvents : [];
  const rawWindows = Array.isArray(workerAst?.windows) ? workerAst.windows : [];
  const threshold = isFiniteNumber(workerAst?.threshold) ? workerAst.threshold : null;
  const windowDurationSec = isFiniteNumber(workerAst?.window_duration_sec)
    ? workerAst.window_duration_sec
    : null;

  const aggregateEvents = rawEvents.map((ev) => ({
    label: ev.label || 'unknown',
    display_label: ev.display_label || ev.label || 'unknown',
    class_id: isFiniteNumber(ev.class_id) ? ev.class_id : null,
    score: readEventScore(ev),
    start_sec: isFiniteNumber(ev.start_sec) ? ev.start_sec : null,
    end_sec: isFiniteNumber(ev.end_sec) ? ev.end_sec : null,
  }));

  const windows = rawWindows.map((win, idx) => ({
    window_index: isFiniteNumber(win.window_index) ? win.window_index : idx,
    start_sec: isFiniteNumber(win.start_sec) ? win.start_sec : null,
    end_sec: isFiniteNumber(win.end_sec) ? win.end_sec : null,
    threshold: isFiniteNumber(win.threshold) ? win.threshold : threshold,
    scores: win.scores && typeof win.scores === 'object' ? win.scores : {},
    detected_events: (Array.isArray(win.detected_events) ? win.detected_events : []).map((d) => ({
      label: d.label || 'unknown',
      class_id: isFiniteNumber(d.class_id) ? d.class_id : null,
      score: readEventScore(d),
    })),
  }));

  // Build seekable timeline bars from window-level detections first; fall back to
  // legacy events only if they genuinely include finite start_sec/end_sec.
  const timelineEvents = [];
  for (const win of windows) {
    if (!isFiniteNumber(win.start_sec) || !isFiniteNumber(win.end_sec) || win.end_sec <= win.start_sec) {
      continue;
    }
    for (const det of win.detected_events) {
      timelineEvents.push({
        label: det.label,
        display_label: det.label,
        score: det.score,
        start_sec: win.start_sec,
        end_sec: win.end_sec,
        window_index: win.window_index,
        is_window_level: true,
      });
    }
  }
  if (timelineEvents.length === 0) {
    for (const ev of aggregateEvents) {
      if (isFiniteNumber(ev.start_sec) && isFiniteNumber(ev.end_sec) && ev.end_sec > ev.start_sec) {
        timelineEvents.push({
          label: ev.label,
          display_label: ev.display_label,
          score: ev.score,
          start_sec: ev.start_sec,
          end_sec: ev.end_sec,
          window_index: null,
          is_window_level: false,
        });
      }
    }
  }

  return {
    threshold,
    windowDurationSec,
    aggregateEvents,
    windows,
    timelineEvents,
  };
}

/**
 * Returns a truthful status-aware UI notice for an executed analysis response.
 */
export function buildAnalysisFeedbackNotice(mode, apiResult) {
  const status = apiResult?.status || 'UNKNOWN';
  const meta = apiResult?.signal_metrics?.audio_worker_analysis || {};
  const failureCodes = meta.failure_codes || {};
  const codeEntries = Object.entries(failureCodes);

  if (status === 'COMPLETED') {
    return {
      tone: 'success',
      message: `Operation '${mode}' COMPLETED (all requested workers succeeded).`,
    };
  }
  if (status === 'PARTIAL') {
    const details = codeEntries.map(([w, c]) => `${w}: ${c}`).join(', ');
    const ramHint = codeEntries.some(([, c]) => c === 'INSUFFICIENT_RAM')
      ? ' Free memory was below the 3.0 GiB safety threshold; close heavy apps and retry.'
      : '';
    return {
      tone: 'warning',
      message: `Operation '${mode}' PARTIAL${details ? ` (${details})` : ''}.${ramHint}`,
    };
  }
  if (status === 'FAILED' || status === 'RESOURCE_LIMIT' || status === 'UNAVAILABLE' || status === 'CANCELLED') {
    const details = codeEntries.map(([w, c]) => `${w}: ${c}`).join(', ');
    const ramHint = codeEntries.some(([, c]) => c === 'INSUFFICIENT_RAM')
      ? ' Available RAM did not meet the 3.0 GiB safety threshold; close heavy apps and retry.'
      : '';
    return {
      tone: 'error',
      message: `Operation '${mode}' ${status}${details ? ` (${details})` : ''}.${ramHint}`,
    };
  }
  return {
    tone: 'warning',
    message: `Operation '${mode}' finished with status '${status}'.`,
  };
}

/**
 * Sanitizes an identifier for safe cross-platform download filenames.
 */
export function sanitizeFilenamePart(value, fallback = 'unknown') {
  if (!value) return fallback;
  const cleaned = String(value).replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '');
  return cleaned || fallback;
}

/**
 * Formats a collision-resistant short identifier for the Analysis History dropdown.
 * Preserves distinguishing prefixes such as `synth-hist-02` vs `synth-hist-03`.
 */
export function formatShortAnalysisId(id) {
  if (!id) return 'unknown';
  const s = String(id).trim();
  if (s.length <= 16) return s;
  return `${s.slice(0, 13)}…${s.slice(-4)}`;
}

/**
 * Builds a unique, filesystem-safe JSON report filename preserving the full analysis ID.
 */
export function buildAudioReportFilename(evidenceId, analysisId = null) {
  const evPart = sanitizeFilenamePart(evidenceId, 'evidence');
  if (!analysisId) {
    return `forensiq_audio_report_${evPart}.json`;
  }
  const anPart = sanitizeFilenamePart(analysisId, 'analysis');
  return `forensiq_audio_report_${evPart}_${anPart}.json`;
}

/**
 * Formats an AudioAnalysisSummary item for the Analysis History selector.
 */
export function formatAnalysisHistoryLabel(item) {
  if (!item || typeof item !== 'object') return 'Unknown analysis';
  const shortId = formatShortAnalysisId(item.id);
  const status = item.status || 'UNKNOWN';
  const tasks = Array.isArray(item.requested_tasks) && item.requested_tasks.length
    ? item.requested_tasks.join(', ')
    : 'unspecified';
  const dur = isFiniteNumber(item.total_execution_ms)
    ? `${(item.total_execution_ms / 1000).toFixed(2)}s`
    : 'N/A';
  let ts = 'Unknown time';
  if (item.created_at) {
    const parsed = new Date(item.created_at);
    if (!Number.isNaN(parsed.getTime())) {
      ts = parsed.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
    }
  }
  const latestTag = item.is_latest ? ' [Latest]' : '';
  return `${ts} · ${status} · ${tasks} · ${dur} · #${shortId}${latestTag}`;
}

/**
 * Resolves the currently displayed analysis and correlations without merging records.
 * When a non-latest historical analysis is selected, returns ONLY that record's data.
 */
export function resolveActiveAnalysisView({
  results,
  selectedAnalysisId,
  selectedAnalysisDetail,
}) {
  const latestAnalysis = results?.latest_analysis || null;
  const latestCorrelations = Array.isArray(results?.correlations) ? results.correlations : [];

  const isHistoricalSelection = Boolean(
    selectedAnalysisId &&
    selectedAnalysisDetail?.analysis &&
    selectedAnalysisDetail.analysis.id === selectedAnalysisId
  );

  if (isHistoricalSelection) {
    return {
      analysis: selectedAnalysisDetail.analysis,
      correlations: Array.isArray(selectedAnalysisDetail.correlations)
        ? selectedAnalysisDetail.correlations
        : [],
      correlationsScope: selectedAnalysisDetail.correlations_scope || 'ANALYSIS_SCOPED',
      isHistorical: !Boolean(selectedAnalysisDetail.is_latest),
      activeAnalysisId: selectedAnalysisDetail.analysis.id,
    };
  }

  return {
    analysis: latestAnalysis,
    correlations: latestCorrelations,
    correlationsScope: 'ANALYSIS_SCOPED',
    isHistorical: false,
    activeAnalysisId: latestAnalysis?.id || null,
  };
}
