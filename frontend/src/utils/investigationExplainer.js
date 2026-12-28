/**
 * Reusable, deterministic, evidence-grounded explainability helpers (Phase 8B).
 *
 * Design principles:
 * - Zero LLM dependency: all explanations are derived strictly from verified dataset
 *   documentation and actual persisted backend records.
 * - No fabricated case facts, timestamps, intent, or criminal conclusions.
 * - Distinguishes general artifact descriptions from actual extracted findings.
 * - Works cleanly for Case 003 (Linux), Case 004 (Windows), and future datasets.
 */

export const CASE_BACKGROUND_CATALOG = {
  'CASE-2026-UBUNTU-BENCHMARK-003': {
    datasetLabel: 'Ubuntu Linux Reference Benchmark (Case 003)',
    sourceOrigin: 'Controlled Ubuntu Linux ext4 forensic disk image (ubuntu-evidence.raw, 30 GB, SHA-256 verified at intake).',
    operatingSystem: 'Linux (Ubuntu — ext4 filesystem)',
    investigationObjective:
      'Examine Linux authentication logs, shell history, account/network configuration, and filesystem metadata to identify user activity, privilege elevation, anomalies, and cross-artifact links.',
    evidenceTypesSummary:
      'Authentication & system logs (auth.log, syslog), interactive shell history (.bash_history), account & group tables (passwd, group), network settings (hosts, resolv.conf), package state (dpkg status), filesystem indices (bodyfile.txt, timeline.csv), and user profile media (JPEG/MP3).',
    scopeOfAnalysis:
      'Read-only analysis of 36 extracted working copies stored in isolated S3 storage. Original raw disk image preserved untouched.',
    keyLimitations: [
      'auth.log is a log excerpt and does not record source client IP addresses for SSH login events.',
      '.bash_history does not record timestamps by default, so shell commands are sequence-ordered only.',
      'A recorded command (such as ssh student@192.168.1.50) proves it was typed, not that a remote connection succeeded.',
      '192.168.1.50 is a private RFC 1918 local address; local /etc/hosts entries do not prove external host ownership.',
    ],
  },
  'CASE-2004-NIST-SCHARDT-004': {
    datasetLabel: 'NIST CFReDS Hacking Case — SCHARDT (Case 004)',
    sourceOrigin: 'NIST Computer Forensics Reference Data Sets (CFReDS) Hacking Case acquisition (SCHARDT.001–.008 with SCHARDT.LOG; MD5 digests verified against acquisition log).',
    operatingSystem: 'Windows (legacy FAT/NTFS user profile artifacts)',
    investigationObjective:
      'Analyze authoritative extracted Windows user profile and mIRC artifacts—including shortcuts, registry hives, browser history, cookies, email/newsgroup stores, chat logs, and packet capture—to reconstruct evidence-backed activity and surface reviewable leads.',
    evidenceTypesSummary:
      'Windows shortcuts (.lnk), mIRC IRC logs, Outlook Express message/newsgroup stores (.dbx), Internet Explorer history/cache (index.dat) and cookies, Windows Registry hives & transaction logs (NTUSER.DAT, UsrClass.dat), INI/URL configuration files, one classic PCAP v2.4 capture (interception), and SCHARDT.LOG acquisition metadata.',
    scopeOfAnalysis:
      'Cloud-backed analysis focuses on authoritative supported artifacts (181 SHA-256-verified objects including SCHARDT.LOG). Original raw disk image segments (8 files), quarantined executables, redundant duplicate copies, unsupported formats, and Phase 6 deferred multimedia remain metadata-only.',
    keyLimitations: [
      'mIRC log lines record local clock times without a verified timezone (UNKNOWN_LOCAL); UTC timestamps are never fabricated.',
      'Windows Registry key last-write timestamps reflect key-level updates, not individual value modifications; .LOG transaction recovery is partial (header metadata only).',
      'Windows shortcuts (.lnk), cached browser files, configured servers, and newsgroup stores do NOT prove execution, intentional browsing, active communication, or user authorship.',
      'Outlook Express Folders.dbx extraction is safety-capped (partial coverage).',
      'Phase 6 image and audio AI models are intentionally outside this release; media items are tracked as metadata only.',
    ],
  },
};

export function isWindowsCaseRecord(activeCase, orchestratorResults = null) {
  return (
    activeCase?.case_profile === 'WINDOWS_SCHARDT_004' ||
    activeCase?.case_number === 'CASE-2004-NIST-SCHARDT-004' ||
    orchestratorResults?.case_profile === 'WINDOWS_SCHARDT_004'
  );
}

/**
 * Returns a consistent, human-readable display label for case selectors,
 * quick-switch buttons, and headers. Technical case numbers remain untouched
 * in database records, S3 keys, case details, and Expert View.
 */
export function formatCaseDisplayLabel(caseObj, isTechnicalView = false) {
  if (!caseObj) return '';
  const num = caseObj.case_number || '';
  const profile = caseObj.case_profile || '';
  if (num === 'CASE-2026-UBUNTU-BENCHMARK-003' || profile === 'LINUX_BENCHMARK_003') {
    return isTechnicalView ? 'Case 003 – Linux (Ubuntu Benchmark)' : 'Case 003 — Linux Computer Investigation';
  }
  if (num === 'CASE-2004-NIST-SCHARDT-004' || profile === 'WINDOWS_SCHARDT_004') {
    return isTechnicalView ? 'Case 004 – Windows (NIST SCHARDT)' : 'Case 004 — Abandoned Laptop Investigation';
  }
  return caseObj.title || num || caseObj.id || 'Unnamed Case';
}

/**
 * Counts evidence tiers dynamically from loaded evidence metadata.
 */
export function computeEvidenceBreakdown(evidenceList = [], evidenceTotal = 0) {
  let metadataOnly = 0;
  let quarantined = 0;
  let deferredMultimodal = 0;
  let partial = 0;
  let warnings = 0;
  const typeCounts = {};

  for (const ev of evidenceList) {
    const meta = ev?.extracted_metadata || {};
    const tier = String(meta.storage_tier || '').toUpperCase();
    const excl = String(meta.exclusion_reason || '').toUpperCase();
    const status = String(meta.parser_support_status || '').toUpperCase();
    const ftype = String(meta.detected_type || ev?.file_type || 'OTHER').toUpperCase();
    const fname = String(ev?.file_name || '').toLowerCase();

    typeCounts[ftype] = (typeCounts[ftype] || 0) + 1;

    if (excl.includes('QUARANTINED_EXECUTABLE') || status === 'QUARANTINED_EXECUTABLE') {
      quarantined += 1;
    }
    if (excl.includes('DEFERRED_MULTIMODAL') || status === 'DEFERRED_PHASE6_MULTIMODAL' || ftype.startsWith('IMAGE_') || ftype === 'AUDIO_WAV') {
      deferredMultimodal += 1;
    }
    if (tier === 'METADATA_ONLY' || meta.upload_eligible === false) {
      metadataOnly += 1;
    } else if (ftype === 'WINDOWS_REGISTRY_TX_LOG' || fname === 'folders.dbx') {
      partial += 1;
    } else if (Array.isArray(meta.warnings) && meta.warnings.length > 0) {
      warnings += 1;
    }
  }

  const total = evidenceTotal || evidenceList.length;
  const cloudBacked = Math.max(0, evidenceList.length - metadataOnly);
  const topCategories = Object.entries(typeCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([type, count]) => ({ type, count, label: type.replace(/_/g, ' ').toLowerCase() }));

  return {
    total,
    loaded: evidenceList.length,
    cloudBacked,
    metadataOnly,
    quarantined,
    deferredMultimodal,
    partial,
    warnings,
    topCategories,
  };
}

/**
 * Builds a complete, evidence-grounded Case Briefing for Case 003, Case 004, or any future case.
 */
export function buildCaseBriefing(activeCase, { evidenceList = [], evidenceTotal = 0, orchestratorResults = null, leads = [], anomalies = [] } = {}) {
  const caseNumber = activeCase?.case_number || '';
  const catalog = CASE_BACKGROUND_CATALOG[caseNumber] || null;
  const evStats = computeEvidenceBreakdown(evidenceList, evidenceTotal);
  const kg = orchestratorResults?.correlations?.knowledge_graph || {};
  const totalEntities = kg.total_entities_in_case ?? kg.nodes_count ?? 0;
  const totalRelationships = kg.total_relationships_in_case ?? kg.edges_count ?? 0;
  const datedCount = orchestratorResults?.correlations?.timeline_events?.length ?? 0;
  const undatedCount = orchestratorResults?.correlations?.undated_activity?.length ?? 0;
  const totalTimeline = datedCount + undatedCount;
  const leadsCount = leads.length || orchestratorResults?.leads?.length || 0;
  const anomaliesCount = anomalies.length || orchestratorResults?.anomalies_count || 0;
  const runStatus = orchestratorResults?.investigation_run?.status || 'NOT_RUN';
  const llmUsed = orchestratorResults?.llm_used;

  const processingModeLabel =
    llmUsed === false
      ? 'Deterministic forensic parsers & correlation rules (no LLM API used)'
      : llmUsed === true
      ? 'Hybrid forensic parsing with LLM-assisted synthesis'
      : 'Persisted forensic investigation results (deterministic extraction; check Agent Activity for run telemetry)';

  const discoveriesSummary = [
    `${evStats.total} evidence record(s) cataloged (${evStats.cloudBacked} cloud-backed/active, ${evStats.metadataOnly} metadata-only).`,
    `${totalEntities} entities linked by ${totalRelationships} observed or inferred relationships.`,
    `${totalTimeline} timeline records reconstructed (${datedCount} dated UTC/recorded, ${undatedCount} undated or unknown-timezone).`,
    `${anomaliesCount} explainable anomaly record(s) and ${leadsCount} candidate investigative lead(s) awaiting human review.`,
  ];

  const defaultEvidenceSummary =
    evStats.topCategories.length > 0
      ? evStats.topCategories.map((c) => `${c.label} (${c.count})`).join(', ')
      : 'Evidence artifact types will appear once artifacts are loaded.';

  return {
    datasetLabel: catalog?.datasetLabel || activeCase?.title || caseNumber || 'Forensic Investigation Case',
    sourceOrigin: catalog?.sourceOrigin || activeCase?.description || 'Ingested case dataset stored in ForensiQ PostgreSQL and configured evidence storage.',
    operatingSystem: catalog?.operatingSystem || activeCase?.case_profile || 'General / Unspecified Profile',
    investigationObjective:
      catalog?.investigationObjective ||
      activeCase?.description ||
      'Examine ingested digital artifacts, reconstruct timelines, surface cross-artifact links, and support human-reviewed investigative leads.',
    evidenceTypesSummary: catalog?.evidenceTypesSummary || defaultEvidenceSummary,
    scopeOfAnalysis:
      catalog?.scopeOfAnalysis ||
      `Case-isolated analysis of ${evStats.total} recorded evidence item(s). ${evStats.metadataOnly > 0 ? `${evStats.metadataOnly} item(s) remain metadata-only.` : ''}`,
    discoveriesSummary,
    limitations:
      catalog?.keyLimitations || [
        'Digital forensic artifacts establish only what is recorded locally; external attribution and user intent require corroboration.',
        'Investigative leads and anomalies are assistive hypotheses requiring human analyst review.',
      ],
    processingModeLabel,
    runStatus,
    metrics: {
      totalEvidence: evStats.total,
      cloudBacked: evStats.cloudBacked,
      metadataOnly: evStats.metadataOnly,
      quarantined: evStats.quarantined,
      deferredMultimodal: evStats.deferredMultimodal,
      totalEntities,
      totalRelationships,
      datedCount,
      undatedCount,
      totalTimeline,
      anomaliesCount,
      leadsCount,
    },
  };
}

/**
 * Builds fast lookup tables to resolve evidence UUIDs, filenames, or paths to actual Evidence objects.
 */
export function buildEvidenceLookup(evidenceList = []) {
  const byId = new Map();
  const byName = new Map();
  const byRelPath = new Map();

  for (const ev of evidenceList) {
    if (!ev) continue;
    if (ev.id) byId.set(String(ev.id).toLowerCase(), ev);
    if (ev.file_name) {
      const fn = String(ev.file_name).toLowerCase();
      if (!byName.has(fn)) byName.set(fn, ev);
    }
    const rel = ev.extracted_metadata?.relative_path;
    if (rel) byRelPath.set(String(rel).toLowerCase(), ev);
  }
  return { byId, byName, byRelPath };
}

/**
 * Resolves raw evidence reference strings (UUIDs, filenames, S3 keys, paths) into displayable, clickable objects.
 */
export function resolveEvidenceRefs(rawRefs = [], evidenceList = []) {
  const lookup = buildEvidenceLookup(evidenceList);
  const seen = new Set();
  const resolved = [];

  for (const ref of rawRefs) {
    if (!ref) continue;
    const rawText = typeof ref === 'object' ? (ref.evidence_id || ref.id || ref.file_name || '') : String(ref);
    if (!rawText) continue;
    const key = rawText.trim().toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    let match = lookup.byId.get(key) || lookup.byName.get(key) || lookup.byRelPath.get(key);
    if (!match && key.includes('/')) {
      const base = key.split('/').pop();
      const strippedUuid = base.replace(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_/i, '');
      match = lookup.byName.get(base) || lookup.byName.get(strippedUuid);
    }
    if (!match && key.includes('_')) {
      const strippedUuid = key.replace(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_/i, '');
      match = lookup.byName.get(strippedUuid);
    }

    if (match) {
      const meta = match.extracted_metadata || {};
      resolved.push({
        raw: rawText,
        evidenceId: match.id,
        fileName: match.file_name,
        relativePath: meta.relative_path || match.file_name,
        detectedType: meta.detected_type || match.file_type || 'ARTIFACT',
        isMetadataOnly: meta.storage_tier === 'METADATA_ONLY' || meta.upload_eligible === false,
        matched: true,
      });
    } else {
      resolved.push({
        raw: rawText,
        evidenceId: null,
        fileName: typeof ref === 'object' ? (ref.file_name || rawText) : rawText,
        relativePath: rawText,
        detectedType: 'REFERENCE',
        isMetadataOnly: false,
        matched: false,
      });
    }
  }
  return resolved;
}

/**
 * Plain-English forensic terminology glossary for non-technical readers.
 */
export const FORENSIC_GLOSSARY = {
  WINDOWS_LNK: 'A Windows shortcut file (.lnk) that points to another file or folder—like a bookmark on a desktop.',
  WINDOWS_REGISTRY_HIVE: 'A central Windows settings database that stores user preferences, recent items, and application configurations.',
  WINDOWS_REGISTRY_TX_LOG: 'A backup journal file (.LOG) Windows uses to keep a Registry database consistent if power is lost.',
  IE_INDEX_DAT: 'An older Internet Explorer index file tracking visited web addresses, cached images, and temporary files.',
  OUTLOOK_EXPRESS_DBX: 'An older email/newsgroup folder file used by Outlook Express to store messages and forum posts.',
  MIRC_LOG: 'A plain-text transcript saved by the mIRC chat program recording channel messages and nickname changes.',
  PCAP_CAPTURE: 'A recording of network traffic packets passing a network interface, showing which addresses and ports communicated.',
  IE_COOKIE_TEXT: 'A small text file saved by Internet Explorer for a website to remember preferences or sessions.',
  INI_CONFIG: 'A simple text settings file organized in [sections] with key=value preferences for a program.',
  INTERNET_SHORTCUT_URL: 'A Windows web bookmark file (.url) storing a website link.',
  ACQUISITION_LOG: 'The forensic technician log created when imaging a disk, recording file sizes and integrity checksums.',
  LOG: 'A text record written automatically by the operating system or a program documenting events like logins or errors.',
};

/**
 * Generates a strict 5-point artifact explanation separating general type info
 * from actual extracted metadata/status stored on this exact Evidence record.
 */
export function buildArtifactFivePointSummary(ev, friendlyInfo) {
  const meta = ev?.extracted_metadata || {};
  const ftype = String(meta.detected_type || ev?.file_type || '').toUpperCase();
  const isMetadataOnly = meta.storage_tier === 'METADATA_ONLY' || meta.upload_eligible === false;
  const warnings = Array.isArray(meta.warnings) ? meta.warnings : [];
  const dupRefs = Array.isArray(meta.duplicate_references) ? meta.duplicate_references : [];
  const st = friendlyInfo?.evidenceStatus || {};

  // 1. What is this artifact?
  const whatIsIt = FORENSIC_GLOSSARY[ftype] || friendlyInfo?.shortDescription || 'A forensic evidence record preserved in this case.';

  // 2. What information does it generally contain?
  const whatItContains = friendlyInfo?.whatItContains || friendlyInfo?.shortDescription || 'Structured or raw digital artifact metadata.';

  // 3. What did ForensiQ ACTUALLY extract / verify for THIS specific record?
  const extractedParts = [];
  if (isMetadataOnly) {
    extractedParts.push(
      `Metadata preserved only (SHA-256 hash, file size, relative path, and classification). File contents were NOT uploaded or parsed${meta.exclusion_reason ? ` — reason: ${meta.exclusion_reason.replace(/_/g, ' ').toLowerCase()}` : ''}.`
    );
  } else {
    extractedParts.push(
      `SHA-256 verified artifact${meta.parser_name ? ` processed by ${meta.parser_name}${meta.parser_version ? ` v${meta.parser_version}` : ''}` : ''} (status: ${st.label || 'Verified'}).`
    );
    if (meta.is_authoritative_working_copy === true) {
      extractedParts.push('Marked as the authoritative working copy for investigation analysis.');
    }
    if (dupRefs.length > 0) {
      extractedParts.push(`${dupRefs.length} duplicate-content source reference(s) tracked so duplicates are not double-counted as independent corroboration.`);
    }
    if (Array.isArray(friendlyInfo?.aiObservations) && friendlyInfo.aiObservations.length > 0) {
      extractedParts.push(`${friendlyInfo.aiObservations.length} documented observation(s) listed below.`);
    }
  }
  if (warnings.length > 0) {
    extractedParts.push(`Parser notes: ${warnings.join(' ')}`);
  }

  // 4. Why might it be relevant?
  let whyRelevant = 'Provides verifiable context and chain-of-custody grounding for the investigation.';
  if (ftype === 'WINDOWS_LNK') whyRelevant = 'Shows files, folders, or storage volumes referenced from the user profile.';
  else if (ftype === 'MIRC_LOG') whyRelevant = 'Records chat channels, nicknames, and communications saved in the mIRC folder.';
  else if (ftype === 'PCAP_CAPTURE') whyRelevant = 'Provides direct packet-level evidence of observed IP endpoints, ports, and conversations.';
  else if (ftype === 'IE_INDEX_DAT') whyRelevant = 'Documents recorded web URLs, access timestamps, and cached resources in Internet Explorer.';
  else if (ftype === 'WINDOWS_REGISTRY_HIVE') whyRelevant = 'Contains user-level settings, TypedURLs, recent docs, and application configuration.';
  else if (ftype === 'OUTLOOK_EXPRESS_DBX') whyRelevant = 'Preserves legacy email headers, subjects, and newsgroup store records.';
  else if (ftype === 'ACQUISITION_LOG') whyRelevant = 'Anchors provenance by documenting the original disk image segments and MD5 hashes.';
  else if (st.status === 'QUARANTINED') whyRelevant = 'Flagged as an executable binary and kept quarantined so analysts can note its presence without risking execution.';
  else if (st.status === 'DEFERRED_MULTIMODAL') whyRelevant = 'Tracked for completeness; content analysis is deferred to the multimodal (Phase 6) pipeline.';
  else if (String(ev?.file_name || '').toLowerCase() === 'auth.log') whyRelevant = 'Primary record of login attempts (accepted and failed) and sudo privilege use.';
  else if (String(ev?.file_name || '').toLowerCase() === '.bash_history') whyRelevant = 'Shows commands typed interactively by the user, including targets referenced.';

  // 5. Limitations
  const limitations = [];
  if (isMetadataOnly) {
    limitations.push('Content was not parsed; only file metadata and hash are available.');
  }
  if (ftype === 'WINDOWS_LNK') limitations.push('A shortcut pointing to a file does NOT prove the file was run or opened.');
  if (ftype === 'IE_INDEX_DAT') limitations.push('Cached entries do NOT prove intentional user browsing (ads, frames, and redirects are cached automatically).');
  if (ftype === 'MIRC_LOG') limitations.push('Timestamps reflect unknown local clock time; no UTC conversion is fabricated.');
  if (ftype === 'WINDOWS_REGISTRY_HIVE') limitations.push('Key last-write timestamps reflect the key container, not individual value edits.');
  if (ftype === 'WINDOWS_REGISTRY_TX_LOG') limitations.push('Partial support: header metadata only; transaction recovery is not implemented.');
  if (ftype === 'OUTLOOK_EXPRESS_DBX') limitations.push('Presence of a newsgroup message does NOT prove the user wrote it. Folders.dbx extraction is safety-capped.');
  if (ftype === 'INI_CONFIG' || ftype === 'INTERNET_SHORTCUT_URL') limitations.push('Configured servers or saved URLs do NOT prove actual network connections.');
  if (ftype === 'IE_COOKIE_TEXT') limitations.push('Sensitive cookie values are redacted; cookies are never replayed.');
  if (String(ev?.file_name || '').toLowerCase() === '.bash_history') limitations.push('Bash history lacks timestamps by default and does not confirm whether commands succeeded.');
  if (String(ev?.file_name || '').toLowerCase() === 'auth.log') limitations.push('Excerpt omits remote client source IP addresses.');
  if (limitations.length === 0) limitations.push('Artifact confirms local record presence only; operator intent and external context require corroboration.');

  return {
    whatIsIt,
    whatItContains,
    whatForensiqExtracted: extractedParts.join(' '),
    whyRelevant,
    limitations,
  };
}

/**
 * Classifies and explains a timeline event in plain English without equating
 * metadata timestamps with confirmed user actions.
 */
export function explainTimelineEvent(evt, isWindowsCase = false) {
  const bucket = String(evt?.timeline_bucket || '').toLowerCase();
  const cat = String(evt?.category || '').toUpperCase();
  const etype = String(evt?.event_type || '').toUpperCase();
  const hasTimestamp = Boolean(evt?.event_timestamp);
  const tz = evt?.timestamp_timezone || (hasTimestamp ? 'UTC' : 'NONE');
  const isAmbiguous = Boolean(evt?.is_timestamp_ambiguous);

  let recordKind = 'Observed Activity';
  let kindColor = 'bg-emerald-950/70 text-emerald-300 border-emerald-800/80';
  let whyItMayMatter = 'Helps establish chronological context alongside other artifacts.';
  let caveat = 'Verify against independent logs before drawing causal conclusions.';

  if (bucket === 'parser_diagnostics') {
    recordKind = 'Parser Diagnostic';
    kindColor = 'bg-orange-950/70 text-orange-300 border-orange-800/80';
    whyItMayMatter = 'Documents parser limits, encoding fallbacks, or partial support so analysts know what was NOT fully extracted.';
    caveat = 'This is an analysis status note, not a user or system event.';
  } else if (bucket === 'configuration_records' || cat === 'CONFIGURATION_RECORD') {
    recordKind = 'Configuration Entry';
    kindColor = 'bg-slate-800 text-slate-300 border-slate-700';
    whyItMayMatter = 'Shows how an application or setting was configured (such as preferences, servers, or URLs).';
    caveat = 'A stored setting does NOT prove the user actively used or connected to the referenced resource.';
  } else if (bucket === 'file_and_app_metadata' || ['FILE_METADATA', 'REGISTRY_METADATA', 'CACHE_OR_COOKIE_METADATA', 'COOKIE_METADATA'].includes(cat)) {
    recordKind = 'Metadata Record';
    kindColor = 'bg-teal-950/70 text-teal-300 border-teal-800/80';
    if (etype.includes('LNK')) {
      whyItMayMatter = 'Records target path and embedded target timestamps referenced by a Windows shortcut.';
      caveat = 'Embedded target timestamps describe the referenced file, NOT when the shortcut was opened or executed.';
    } else if (cat === 'REGISTRY_METADATA') {
      whyItMayMatter = 'Indicates when a Windows Registry key container was last modified.';
      caveat = 'Key last-write times apply to the whole key—not to an individual value inside it.';
    } else if (cat === 'COOKIE_METADATA' || cat === 'CACHE_OR_COOKIE_METADATA') {
      whyItMayMatter = 'Records cached web resource or cookie metadata associated with a domain.';
      caveat = 'Cached files and cookies can be created automatically by embedded frames, ads, or redirects.';
    } else {
      whyItMayMatter = 'Documents filesystem or application metadata timestamp values.';
      caveat = 'Metadata timestamps alone do NOT prove intentional user action.';
    }
  } else if (cat === 'NETWORK_ACTIVITY') {
    recordKind = 'Observed Network Event';
    kindColor = 'bg-indigo-950/70 text-indigo-300 border-indigo-800/80';
    whyItMayMatter = 'Captures direct packet-level endpoints, ports, and protocol conversations recorded on the wire.';
    caveat = 'Observed network traffic is not classified as malicious without corroborating evidence.';
  } else if (cat === 'BROWSER_HISTORY') {
    recordKind = 'Browser History Record';
    kindColor = 'bg-cyan-950/70 text-cyan-300 border-cyan-800/80';
    whyItMayMatter = 'Records a URL reference and timestamp stored in Internet Explorer history.';
    caveat = 'History entries may include automated redirects or frames; review the URL context.';
  } else if (cat.includes('COMMUNICATION')) {
    recordKind = hasTimestamp && !isAmbiguous ? 'Communication Record' : 'Uncertain-Time Chat Record';
    kindColor = 'bg-sky-950/70 text-sky-300 border-sky-800/80';
    whyItMayMatter = 'Captures message/channel activity from email, newsgroup, or IRC communication stores.';
    caveat = isWindowsCase && tz === 'UNKNOWN_LOCAL'
      ? 'Recorded local clock time has an unknown timezone; no UTC time is fabricated.'
      : 'Stored messages do not automatically establish real-world identity or device-user authorship.';
  } else if (cat === 'SHELL_ACTIVITY') {
    recordKind = 'Undated Shell Command';
    kindColor = 'bg-amber-950/70 text-amber-300 border-amber-800/80';
    whyItMayMatter = 'Records the sequence of commands typed in the interactive terminal.';
    caveat = 'Standard bash history omits timestamps and does not prove command execution succeeded.';
  } else if (cat === 'AUTHENTICATION') {
    recordKind = 'Observed Login Event';
    kindColor = 'bg-rose-950/70 text-rose-300 border-rose-800/80';
    whyItMayMatter = 'Documents an accepted login, failed login, or sudo privilege use.';
    caveat = 'Check source IP logs where available; excerpts may omit remote client addresses.';
  } else if (!hasTimestamp || isAmbiguous) {
    recordKind = 'Uncertain Timestamp';
    kindColor = 'bg-amber-950/70 text-amber-300 border-amber-800/80';
    whyItMayMatter = 'Preserved without fabricating a timestamp so investigators keep complete situational awareness.';
    caveat = 'Exact date/time or timezone could not be reliably established from the source artifact.';
  }

  let whenLabel = 'No timestamp recorded';
  if (hasTimestamp) {
    const clean = String(evt.event_timestamp).replace('Z', '').replace('T', ' ');
    whenLabel = `${clean} (${tz})${evt.is_timestamp_ambiguous ? ' — uncertain/inferred' : ''}`;
  } else if (evt?.timestamp_raw && evt.timestamp_raw !== 'NO_TIMESTAMP_RECORDED') {
    whenLabel = `Raw local time: ${evt.timestamp_raw} (${tz} — date/UTC unknown)`;
  }

  const plainDescription =
    evt?.normalized_description ||
    evt?.raw_event ||
    (Array.isArray(evt?.warnings) && evt.warnings.length > 0 ? evt.warnings.join(' | ') : '') ||
    `${evt?.artifact_type || evt?.event_type || 'Record'} in ${evt?.source_filename || 'evidence'}`;

  return {
    recordKind,
    kindColor,
    plainDescription,
    whenLabel,
    whyItMayMatter,
    caveat,
  };
}

/**
 * Generates a structured 6-question explanation for any investigative lead,
 * linking supporting evidence IDs to clickable real artifacts and matching KG relationships.
 */
export function buildLeadSixQuestions(lead, { evidenceList = [], relationships = [] } = {}) {
  const rawRefs = lead?.supporting_evidence_ids || lead?.supporting_evidence || [];
  const resolvedEvidence = resolveEvidenceRefs(rawRefs, evidenceList);

  const matchedNamesLower = new Set(resolvedEvidence.map((e) => String(e.fileName || '').toLowerCase()).filter(Boolean));
  const matchedIdsLower = new Set(resolvedEvidence.map((e) => String(e.evidenceId || '').toLowerCase()).filter(Boolean));
  const explicitRelIds = new Set(
    (lead?.relationship_ids || lead?.supporting_relationships || []).map((x) => String(typeof x === 'object' ? x.id : x))
  );

  const relatedEdges = relationships.filter((r) => {
    if (explicitRelIds.size > 0 && explicitRelIds.has(String(r.id))) return true;
    const srcArt = String(r.source_artifact || r.evidence_source || '').toLowerCase();
    for (const fn of matchedNamesLower) {
      if (fn.length >= 4 && srcArt.includes(fn)) return true;
    }
    const supIds = r.supporting_evidence_ids || r.properties?.supporting_evidence_ids || [];
    return supIds.some((id) => matchedIdsLower.has(String(id).toLowerCase()));
  }).slice(0, 6);

  const observedFacts = lead?.directly_established_facts || [];
  const nextSteps =
    (Array.isArray(lead?.recommended_next_action) && lead.recommended_next_action.length > 0
      ? lead.recommended_next_action
      : lead?.next_recommended_actions) || [];
  const unknowns = lead?.unknowns_and_limitations || [];
  const alternatives = lead?.alternative_explanations || [];

  return {
    q1Discovered: lead?.summary || lead?.title || 'See lead details.',
    q2SupportingEvidence: resolvedEvidence,
    q3Connections: relatedEdges,
    q3FallbackText:
      relatedEdges.length > 0
        ? `Linked through ${relatedEdges.length} recorded knowledge-graph relationship(s) shown below.`
        : observedFacts.length > 0
        ? 'Artifacts are linked by shared identifiers documented in the established observations below (no explicit relationship ID stored on this lead record).'
        : 'Supporting artifacts were evaluated together by the lead synthesis engine; inspect the Knowledge Graph for full link context.',
    q4WhyItMatters:
      lead?.investigative_hypothesis ||
      lead?.priority_rationale ||
      'Prioritized to guide human investigator review toward potentially relevant evidence without declaring guilt.',
    q5NextSteps: nextSteps,
    q6NotProven: [...unknowns, ...alternatives.map((a) => `Alternative explanation: ${a}`)],
  };
}

/**
 * Generates uniform plain-English anomaly explanation for Case 003, Case 004, and future cases.
 */
export function buildAnomalyExplanation(anomaly, { evidenceList = [] } = {}) {
  const rawEvIds = anomaly?.evidence_ids || (anomaly?.source_evidence_id ? [anomaly.source_evidence_id] : []);
  if (rawEvIds.length === 0 && anomaly?.source_filename) {
    rawEvIds.push(anomaly.source_filename);
  }
  const resolvedEvidence = resolveEvidenceRefs(rawEvIds, evidenceList);
  const cat = String(anomaly?.anomaly_category || '').toUpperCase();

  let defaultHowDetected = 'Flagged by ForensiQ deterministic anomaly-detection rules comparing observed artifact metadata against expected baselines.';
  let defaultSteps = 'Inspect the supporting evidence record in the Evidence Vault and cross-check nearby timeline events before reaching any conclusion.';
  if (cat === 'EXTENSION_SIGNATURE_MISMATCH') {
    defaultHowDetected = 'Compared file header magic bytes (binary signature) against the declared filename extension without executing the file.';
    defaultSteps = 'Verify the file path, parent installer context, and SHA-256 hash against known software baselines while keeping the executable quarantined.';
  } else if (cat === 'CONTENT_SIGNATURE_MISMATCH') {
    defaultHowDetected = 'Detected mismatch between binary file signature/content header and file extension during signature-first classification.';
    defaultSteps = 'Review the parent directory or browser cache context (e.g. HTTP redirect/error page returned under an image extension) before treating as suspicious.';
  } else if (cat === 'AUTHENTICATION') {
    defaultHowDetected = 'Cross-referenced SSH authentication failures in auth.log against registered local accounts in /etc/passwd.';
    defaultSteps = 'Check rotated authentication logs or upstream firewall/gateway captures (if available) to identify the originating client address.';
  } else if (cat === 'HARDWARE_PERIPHERAL') {
    defaultHowDetected = 'Compared kernel device attachment timestamp against authenticated session timing in auth.log.';
    defaultSteps = 'Inspect kernel/udev logs or disk mount records on the full image to identify device vendor/product IDs and whether it was a virtual or physical device.';
  }

  return {
    whatWasUnusual: anomaly?.what_happened || anomaly?.plain_english_explanation || anomaly?.explanation || anomaly?.title,
    howDetected: anomaly?.why_flagged || anomaly?.detection_rationale || anomaly?.detection_rule || defaultHowDetected,
    legitimateExplanations: anomaly?.what_remains_uncertain || anomaly?.alternative_explanation || 'Routine system, installer, or user activity can produce similar records; human verification is required.',
    supportingEvidence: resolvedEvidence,
    recommendedSteps: anomaly?.recommended_action || defaultSteps,
    severityRationale: anomaly?.severity_criteria || `Severity "${anomaly?.severity || 'LOW'}" reflects evidence-integrity or deviation priority—NOT a determination of malicious intent.`,
  };
}

/**
 * Generates an understandable, 8-section Investigation Story strictly grounded in actual case data.
 */
export function buildInvestigationStory(activeCase, { evidenceList = [], evidenceTotal = 0, orchestratorResults = null, leads = [], anomalies = [] } = {}) {
  const briefing = buildCaseBriefing(activeCase, { evidenceList, evidenceTotal, orchestratorResults, leads, anomalies });
  const kg = orchestratorResults?.correlations?.knowledge_graph || {};
  const edges = kg.edges || [];
  const observedEdges = edges.filter((e) => String(e.classification || 'OBSERVED').toUpperCase() === 'OBSERVED').length;
  const inferredEdges = edges.filter((e) => String(e.classification || '').toUpperCase() === 'INFERRED').length;
  const telemetry = orchestratorResults?.agent_telemetry || [];
  const completedAgents = telemetry.filter((t) => String(t.status || '').toUpperCase() === 'COMPLETED').length;

  return {
    briefing,
    verifiedFacts: [
      `${briefing.metrics.totalEvidence} evidence metadata record(s) are cataloged under isolated case ${activeCase?.case_number}.`,
      `${briefing.metrics.cloudBacked} active artifact(s) are SHA-256 verified in storage; ${briefing.metrics.metadataOnly} remain metadata-only.`,
      `${briefing.metrics.totalTimeline} timeline records were persisted or reconstructed (${briefing.metrics.datedCount} with recorded timestamps, ${briefing.metrics.undatedCount} undated/unknown-timezone).`,
      telemetry.length > 0
        ? `${completedAgents} of ${telemetry.length} orchestration agent stage(s) recorded COMPLETED telemetry (${briefing.processingModeLabel}).`
        : `Persisted investigation run status: ${briefing.runStatus}.`,
    ],
    correlationSummary: {
      totalEntities: briefing.metrics.totalEntities,
      totalRelationships: briefing.metrics.totalRelationships,
      sampleObserved: observedEdges,
      sampleInferred: inferredEdges,
      isSampled: Boolean(kg.is_sampled),
    },
    unresolvedQuestions: briefing.limitations,
    nextSteps: leads
      .flatMap((l) => (Array.isArray(l.recommended_next_action) && l.recommended_next_action.length > 0 ? l.recommended_next_action : l.next_recommended_actions || []))
      .filter(Boolean)
      .slice(0, 6),
  };
}
