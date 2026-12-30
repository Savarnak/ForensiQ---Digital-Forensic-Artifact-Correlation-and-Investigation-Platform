import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildObservationIndex,
  formatLeadSupportSummary,
  resolveSafeSeekTarget,
  summarizeMultimodalState,
} from './multimodalAudioAdapter.js';

const SAMPLE_RESULT = {
  transient: true,
  missing_modalities: ['community1'],
  observation_summaries: [{ evidence_id: 'ev-1', analysis_id: 'an-1', analysis_status: 'PARTIAL' }],
  audio_relative_timelines: [
    {
      evidence_id: 'ev-1',
      audio_analysis_id: 'an-1',
      events: [{ event_id: 'AOBS-1', evidence_id: 'ev-1', audio_analysis_id: 'an-1', start_offset_sec: 4.25 }],
    },
    {
      evidence_id: 'ev-2',
      audio_analysis_id: 'an-2',
      events: [{ event_id: 'AOBS-2', evidence_id: 'ev-2', audio_analysis_id: 'an-2', start_offset_sec: 9.5 }],
    },
  ],
  audio_absolute_timeline_events: [],
  audio_candidate_correlations: [{ correlation_id: 'ACOR-1' }],
  audio_candidate_leads: [
    {
      lead_id: 'ALEAD-1',
      support_summary: {
        evidence_record_count: 2,
        known_unique_content_count: 1,
        unknown_hash_evidence_count: 1,
        observation_count: 1,
      },
    },
  ],
};

test('builds observation index across multiple recording-relative timelines', () => {
  const idx = buildObservationIndex(SAMPLE_RESULT);
  assert.equal(Object.keys(idx).length, 2);
  assert.equal(idx['AOBS-1'].start_offset_sec, 4.25);
  assert.equal(idx['AOBS-2'].evidence_id, 'ev-2');
});

test('allows seek only for matching active evidence and analysis IDs', () => {
  const idx = buildObservationIndex(SAMPLE_RESULT);
  const ok = resolveSafeSeekTarget(idx, 'AOBS-1', 'ev-1', 'an-1');
  assert.equal(ok.allowed, true);
  assert.equal(ok.offsetSec, 4.25);

  // Cross-recording mismatch blocked!
  const crossEv = resolveSafeSeekTarget(idx, 'AOBS-2', 'ev-1', 'an-1');
  assert.equal(crossEv.allowed, false);
  assert.equal(crossEv.reason, 'CROSS_RECORDING_OR_ANALYSIS_MISMATCH');

  // Historical analysis mismatch blocked!
  const crossAn = resolveSafeSeekTarget(idx, 'AOBS-1', 'ev-1', 'an-OLD');
  assert.equal(crossAn.allowed, false);
  assert.equal(crossAn.reason, 'CROSS_RECORDING_OR_ANALYSIS_MISMATCH');

  // Missing observation handled gracefully
  const missing = resolveSafeSeekTarget(idx, 'AOBS-NONE', 'ev-1', 'an-1');
  assert.equal(missing.allowed, false);
  assert.equal(missing.reason, 'OBSERVATION_NOT_FOUND');
});

test('formats lead support summary including unknown-hash counts', () => {
  const s = formatLeadSupportSummary(SAMPLE_RESULT.audio_candidate_leads[0]);
  assert.deepEqual(s, {
    evidenceRecords: 2,
    knownUniqueHashes: 1,
    unknownHashEvidence: 1,
    observations: 1,
  });
});

test('summarizes disabled, empty, partial, and ready multimodal states', () => {
  assert.equal(summarizeMultimodalState({ capabilities: { audio_investigation_integration_enabled: false } }).mode, 'FEATURE_DISABLED');
  const ready = summarizeMultimodalState({ capabilities: { audio_investigation_integration_enabled: true }, result: SAMPLE_RESULT });
  assert.equal(ready.mode, 'READY');
  assert.equal(ready.transient, true);
  assert.equal(ready.hasPartial, true);
  assert.deepEqual(ready.missingModalities, ['community1']);
  assert.equal(ready.timelineCount, 2);

  const empty = summarizeMultimodalState({
    capabilities: { audio_investigation_integration_enabled: true },
    result: { audio_candidate_leads: [], audio_candidate_correlations: [], audio_relative_timelines: [] },
  });
  assert.equal(empty.mode, 'EMPTY');
});
