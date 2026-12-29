import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SUPPORTED_LANGUAGE_OPTIONS,
  adaptAstResults,
  buildAnalysisFeedbackNotice,
  buildAudioReportFilename,
  formatAnalysisHistoryLabel,
  formatAudioTimestamp,
  formatShortAnalysisId,
  formatUncalibratedScore,
  resolveActiveAnalysisView,
  sanitizeFilenamePart,
} from './audioResultAdapter.js';

test('adapts actual Tamil report AST score 0.640477 and window 0-9.184s', () => {
  const events = [{ label: 'other_or_unclassified_sound', score: 0.640477, class_id: 9 }];
  const signalMetrics = {
    audio_worker_analysis: {
      workers: {
        ast: {
          results: {
            threshold: 0.35,
            window_duration_sec: 10.0,
            windows: [
              {
                window_index: 0,
                start_sec: 0,
                end_sec: 9.184,
                threshold: 0.35,
                scores: { other_or_unclassified_sound: 0.640477, vehicle_sound: 0.01 },
                detected_events: [{ label: 'other_or_unclassified_sound', score: 0.640477, class_id: 9 }],
              },
            ],
          },
        },
      },
    },
  };

  const adapted = adaptAstResults(events, signalMetrics);
  assert.equal(adapted.threshold, 0.35);
  assert.equal(adapted.aggregateEvents[0].score, 0.640477);
  assert.equal(adapted.windows.length, 1);
  assert.equal(adapted.windows[0].start_sec, 0);
  assert.equal(adapted.windows[0].end_sec, 9.184);
  assert.equal(adapted.timelineEvents.length, 1);
  assert.equal(adapted.timelineEvents[0].score, 0.640477);
  assert.equal(adapted.timelineEvents[0].start_sec, 0);
  assert.equal(adapted.timelineEvents[0].end_sec, 9.184);
  assert.equal(formatUncalibratedScore(0.640477), '0.6405');
});

test('distinguishes genuine zero from missing values and supports legacy events', () => {
  assert.equal(formatAudioTimestamp(0), '0:00');
  assert.equal(formatAudioTimestamp(null), 'N/A');
  assert.equal(formatUncalibratedScore(0), '0.0000');
  assert.equal(formatUncalibratedScore(undefined), 'N/A');

  const legacy = adaptAstResults([
    { label: 'vehicle_sound', confidence: 0.72, start_sec: 2.0, end_sec: 5.5 },
  ]);
  assert.equal(legacy.timelineEvents.length, 1);
  assert.equal(legacy.timelineEvents[0].score, 0.72);
  assert.equal(legacy.timelineEvents[0].start_sec, 2.0);
});

test('language options contain only canonical values', () => {
  assert.deepEqual(
    SUPPORTED_LANGUAGE_OPTIONS.map((o) => o.value),
    ['', 'en', 'hi', 'ta']
  );
});

test('truthful status-aware feedback notices', () => {
  assert.equal(buildAnalysisFeedbackNotice('analyze', { status: 'COMPLETED' }).tone, 'success');
  const partial = buildAnalysisFeedbackNotice('analyze', {
    status: 'PARTIAL',
    signal_metrics: { audio_worker_analysis: { failure_codes: { community1: 'INSUFFICIENT_RAM' } } },
  });
  assert.equal(partial.tone, 'warning');
  assert.match(partial.message, /3\.0 GiB/);
  const failed = buildAnalysisFeedbackNotice('analyze', {
    status: 'FAILED',
    signal_metrics: { audio_worker_analysis: { failure_codes: { whisper: 'MODEL_LOAD_FAILED' } } },
  });
  assert.equal(failed.tone, 'error');
  assert.match(failed.message, /MODEL_LOAD_FAILED/);
});

test('formats analysis history selector labels deterministically', () => {
  const label = formatAnalysisHistoryLabel({
    id: 'an-0002-partial-1234',
    status: 'PARTIAL',
    requested_tasks: ['transcribe', 'classify'],
    total_execution_ms: 5400,
    created_at: '2026-12-29T10:05:00Z',
    is_latest: false,
  });
  assert.match(label, /2026-12-29 10:05:00Z/);
  assert.match(label, /PARTIAL/);
  assert.match(label, /transcribe, classify/);
  assert.match(label, /5\.40s/);
  assert.match(label, /#an-0002-parti/);
  assert.doesNotMatch(label, /\[Latest\]/);

  const latestLabel = formatAnalysisHistoryLabel({
    id: 'an-0003-completed',
    status: 'COMPLETED',
    requested_tasks: ['transcribe'],
    total_execution_ms: 12000,
    created_at: '2026-12-29T10:10:00Z',
    is_latest: true,
  });
  assert.match(latestLabel, /\[Latest\]/);
});

test('resolveActiveAnalysisView isolates historical results without merging', () => {
  const results = {
    latest_analysis: { id: 'latest-1', status: 'COMPLETED', full_transcript: 'latest text' },
    correlations: [{ id: 'corr-latest' }],
  };
  const historicalDetail = {
    is_latest: false,
    correlations_scope: 'ANALYSIS_SCOPED',
    analysis: { id: 'hist-1', status: 'PARTIAL', full_transcript: 'historical text' },
    correlations: [{ id: 'corr-hist' }],
  };

  // Default: latest
  const viewLatest = resolveActiveAnalysisView({
    results,
    selectedAnalysisId: null,
    selectedAnalysisDetail: null,
  });
  assert.equal(viewLatest.isHistorical, false);
  assert.equal(viewLatest.activeAnalysisId, 'latest-1');
  assert.deepEqual(viewLatest.correlations, [{ id: 'corr-latest' }]);

  // Historical selected: strictly isolated
  const viewHist = resolveActiveAnalysisView({
    results,
    selectedAnalysisId: 'hist-1',
    selectedAnalysisDetail: historicalDetail,
  });
  assert.equal(viewHist.isHistorical, true);
  assert.equal(viewHist.activeAnalysisId, 'hist-1');
  assert.equal(viewHist.analysis.full_transcript, 'historical text');
  assert.deepEqual(viewHist.correlations, [{ id: 'corr-hist' }]);

  // Stale detail (mismatched selectedAnalysisId) is ignored
  const viewStale = resolveActiveAnalysisView({
    results,
    selectedAnalysisId: 'hist-2',
    selectedAnalysisDetail: historicalDetail,
  });
  assert.equal(viewStale.isHistorical, false);
  assert.equal(viewStale.activeAnalysisId, 'latest-1');
});

test('unique short analysis IDs and safe report filenames distinguish synthetic history records', () => {
  const id2 = 'synth-hist-02-0000-0000-000000000000';
  const id3 = 'synth-hist-03-0000-0000-000000000000';
  const short2 = formatShortAnalysisId(id2);
  const short3 = formatShortAnalysisId(id3);
  assert.notEqual(short2, short3);
  assert.match(short2, /synth-hist-02/);
  assert.match(short3, /synth-hist-03/);

  const f2 = buildAudioReportFilename('94c9a92e-7397-4cf1-9fec-1642bda4a4c6', id2);
  const f3 = buildAudioReportFilename('94c9a92e-7397-4cf1-9fec-1642bda4a4c6', id3);
  assert.notEqual(f2, f3);
  assert.match(f2, new RegExp(id2));
  assert.equal(sanitizeFilenamePart('bad/id:with*chars?'), 'bad_id_with_chars');
});
