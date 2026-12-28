/**
 * Canonical resolver mapping the 12 logical Case 004 WSUP-* references emitted by
 * deterministic activity reconstruction to their verified hash-based
 * `extracted_metadata.wsup_evidence_id` and exact `original_source_path`
 * from the M6B supplemental manifest.
 *
 * Strict rule: zero filename-only guessing. Unmapped or ambiguous refs return null.
 */
export const CASE004_CANONICAL_WSUP_MAP = Object.freeze({
  'WSUP-123WASP-INSTALL': {
    wsupId: 'WSUP-3622D6EA28511AB7',
    sourcePath: 'Program Files/123WASP/INSTALL.LOG',
  },
  'WSUP-123WASP_SETUP.EXE-333BB1F4.pf': {
    wsupId: 'WSUP-CC8C50E1A538596C',
    sourcePath: 'WINDOWS/Prefetch/123WASP_SETUP.EXE-333BB1F4.pf',
  },
  'WSUP-A32-19.EXE-311D8B04.pf': {
    wsupId: 'WSUP-136EA3E1F5371A22',
    sourcePath: 'WINDOWS/Prefetch/A32-19.EXE-311D8B04.pf',
  },
  'WSUP-Agent-INSTALL': {
    wsupId: 'WSUP-CB6FFF751C47E447',
    sourcePath: 'Program Files/Agent/INSTALL.LOG',
  },
  'WSUP-CAIN25B45.EXE-056F3A6E.pf': {
    wsupId: 'WSUP-CA101626A267039A',
    sourcePath: 'WINDOWS/Prefetch/CAIN25B45.EXE-056F3A6E.pf',
  },
  'WSUP-CUTE3032.EXE-1F409A25.pf': {
    wsupId: 'WSUP-E11847371D2797C1',
    sourcePath: 'WINDOWS/Prefetch/CUTE3032.EXE-1F409A25.pf',
  },
  'WSUP-Cain-INSTALL': {
    wsupId: 'WSUP-8D74F59CD198DDFD',
    sourcePath: 'Program Files/Cain/Install.log',
  },
  'WSUP-CuteFTP-INSTALL': {
    wsupId: 'WSUP-E347EFFCEC3B7EAE',
    sourcePath: 'Program Files/GlobalSCAPE/CuteFTP/INSTALL.LOG',
  },
  'WSUP-ETHEREAL-SETUP-0.10.6.EXE-1D932600.pf': {
    wsupId: 'WSUP-399395BE534F33BF',
    sourcePath: 'WINDOWS/Prefetch/ETHEREAL-SETUP-0.10.6.EXE-1D932600.pf',
  },
  'WSUP-INFO2': {
    wsupId: 'WSUP-337FA1519A323754',
    sourcePath: 'RECYCLER/S-1-5-21-2000478354-688789844-1708537768-1003/INFO2',
  },
  'WSUP-LALSETUP250.EXE-36C95679.pf': {
    wsupId: 'WSUP-A477B3692F099400',
    sourcePath: 'WINDOWS/Prefetch/LALSETUP250.EXE-36C95679.pf',
  },
  'WSUP-WINPCAP_3_01_A.EXE-1E3EDEDC.pf': {
    wsupId: 'WSUP-19061D3DDF0FA809',
    sourcePath: 'WINDOWS/Prefetch/WINPCAP_3_01_A.EXE-1E3EDEDC.pf',
  },
});

export function resolveCanonicalEvidence(refId, evidenceList = [], expectedCaseId = null) {
  const raw = String(refId || '').trim();
  if (!raw || !Array.isArray(evidenceList) || evidenceList.length === 0) return null;
  const scopedList = expectedCaseId
    ? evidenceList.filter((ev) => String(ev?.case_id || '') === String(expectedCaseId))
    : evidenceList;
  if (scopedList.length === 0) return null;
  const key = raw.toLowerCase();

  // 1. Direct DB UUID match
  const byUuid = scopedList.find((ev) => String(ev?.id || '').toLowerCase() === key);
  if (byUuid) return { evidence: byUuid, method: 'DIRECT_UUID' };

  // 2. Direct persisted canonical hash ID match (extracted_metadata.wsup_evidence_id)
  const byWsupMeta = scopedList.filter(
    (ev) => String(ev?.extracted_metadata?.wsup_evidence_id || '').toLowerCase() === key
  );
  if (byWsupMeta.length === 1) return { evidence: byWsupMeta[0], method: 'CANONICAL_WSUP_ID' };
  if (byWsupMeta.length > 1) return null; // reject ambiguous

  // 3. Verified logical WSUP-* -> canonical manifest hash ID mapping (Case 004 only)
  const mapped = CASE004_CANONICAL_WSUP_MAP[raw];
  if (mapped) {
    const byMappedId = scopedList.filter(
      (ev) =>
        String(ev?.extracted_metadata?.wsup_evidence_id || '').toLowerCase() ===
        mapped.wsupId.toLowerCase()
    );
    if (byMappedId.length === 1) return { evidence: byMappedId[0], method: 'VERIFIED_MANIFEST_MAPPING' };

    const bySourcePath = scopedList.filter(
      (ev) =>
        String(ev?.extracted_metadata?.original_source_path || '').toLowerCase() ===
        mapped.sourcePath.toLowerCase()
    );
    if (bySourcePath.length === 1) return { evidence: bySourcePath[0], method: 'VERIFIED_SOURCE_PATH' };
  }

  return null;
}
