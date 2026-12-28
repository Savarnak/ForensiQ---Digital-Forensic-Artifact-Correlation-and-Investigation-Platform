import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CASE004_CANONICAL_WSUP_MAP,
  resolveCanonicalEvidence,
} from './canonicalEvidenceResolver.js';

const mockEvidence = Object.entries(CASE004_CANONICAL_WSUP_MAP).map(
  ([logical, info], idx) => ({
    id: `00000000-0000-4000-8000-${String(idx + 1).padStart(12, '0')}`,
    file_name: info.sourcePath.split('/').pop(),
    extracted_metadata: {
      wsup_evidence_id: info.wsupId,
      original_source_path: info.sourcePath,
      storage_policy: 'APPROVED_UPLOAD',
    },
  })
);

test('resolves all 12 logical Case 004 WSUP-* refs via verified manifest mapping', () => {
  const keys = Object.keys(CASE004_CANONICAL_WSUP_MAP);
  assert.equal(keys.length, 12);
  for (const logical of keys) {
    const res = resolveCanonicalEvidence(logical, mockEvidence);
    assert.ok(res, `Expected resolution for ${logical}`);
    assert.equal(res.method, 'VERIFIED_MANIFEST_MAPPING');
    assert.equal(
      res.evidence.extracted_metadata.wsup_evidence_id,
      CASE004_CANONICAL_WSUP_MAP[logical].wsupId
    );
  }
});

test('resolves direct database UUID and canonical wsup_evidence_id', () => {
  const target = mockEvidence[0];
  const byUuid = resolveCanonicalEvidence(target.id, mockEvidence);
  assert.equal(byUuid?.method, 'DIRECT_UUID');
  assert.equal(byUuid?.evidence.id, target.id);

  const byHash = resolveCanonicalEvidence(
    target.extracted_metadata.wsup_evidence_id,
    mockEvidence
  );
  assert.equal(byHash?.method, 'CANONICAL_WSUP_ID');
  assert.equal(byHash?.evidence.id, target.id);
});

test('rejects ambiguous canonical IDs and missing references (no filename fallback)', () => {
  const dup = [
    ...mockEvidence,
    {
      id: 'dup-id-2',
      file_name: 'INSTALL.LOG',
      extracted_metadata: {
        wsup_evidence_id: 'WSUP-3622D6EA28511AB7',
      },
    },
  ];
  assert.equal(resolveCanonicalEvidence('WSUP-3622D6EA28511AB7', dup), null);
  assert.equal(resolveCanonicalEvidence('WSUP-DOES-NOT-EXIST', mockEvidence), null);
  assert.equal(resolveCanonicalEvidence('INSTALL.LOG', mockEvidence), null);
});

test('rejects cross-case resolution when expectedCaseId is specified', () => {
  const c3List = [
    {
      id: 'c3-uuid-1',
      case_id: 'f33a71b9-4ab2-4572-859f-8ac27ff7cd9a',
      file_name: 'INFO2',
      extracted_metadata: {
        wsup_evidence_id: 'WSUP-337FA1519A323754',
        original_source_path: 'RECYCLER/S-1-5-21-2000478354-688789844-1708537768-1003/INFO2',
      },
    },
  ];
  assert.equal(
    resolveCanonicalEvidence('WSUP-INFO2', c3List, '3cafbc82-f6b0-4979-a81f-1626a62ee076'),
    null
  );
  const c4List = [{ ...c3List[0], case_id: '3cafbc82-f6b0-4979-a81f-1626a62ee076' }];
  const ok = resolveCanonicalEvidence('WSUP-INFO2', c4List, '3cafbc82-f6b0-4979-a81f-1626a62ee076');
  assert.equal(ok?.method, 'VERIFIED_MANIFEST_MAPPING');
});

test('preserves restricted metadata flag without stripping storage_policy', () => {
  const restrictedList = [
    {
      id: 'res-uuid-1',
      file_name: 'SAM',
      extracted_metadata: {
        wsup_evidence_id: 'WSUP-RESTRICTED-0001',
        storage_policy: 'RESTRICTED_LOCAL_ONLY',
      },
    },
  ];
  const res = resolveCanonicalEvidence('WSUP-RESTRICTED-0001', restrictedList);
  assert.equal(res?.evidence.extracted_metadata.storage_policy, 'RESTRICTED_LOCAL_ONLY');
});
