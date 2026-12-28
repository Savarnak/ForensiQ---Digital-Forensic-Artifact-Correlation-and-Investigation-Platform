/**
 * Phase 8C — Visual Intelligence & Layperson-Friendly UX Helpers.
 *
 * Maps technical forensic concepts into plain-English, visual-first categories
 * and concise labels while preserving exact technical terms in tooltips,
 * expandable details, and Forensic Expert View.
 */

export const BENCHMARK_CASE_IDS = new Set([
  'f33a71b9-4ab2-4572-859f-8ac27ff7cd9a',
  '3cafbc82-f6b0-4979-a81f-1626a62ee076',
]);

export const BENCHMARK_CASE_NUMBERS = new Set([
  'CASE-2026-UBUNTU-BENCHMARK-003',
  'CASE-2004-NIST-SCHARDT-004',
]);

export function isBenchmarkCaseObj(caseObj) {
  if (!caseObj) return false;
  return (
    BENCHMARK_CASE_IDS.has(String(caseObj.id || '')) ||
    BENCHMARK_CASE_NUMBERS.has(String(caseObj.case_number || ''))
  );
}

/**
 * Primary layperson-friendly labels (technical terms preserved in tooltips/Expert View).
 */
export const LAYPERSON_TERMS = {
  entities: {
    simple: 'Identified people, objects & references',
    short: 'Key items',
    expert: 'Entities',
  },
  relationships: {
    simple: 'Evidence connections',
    short: 'Connections',
    expert: 'Relationships',
  },
  anomalies: {
    simple: 'Unusual findings',
    short: 'Unusual findings',
    expert: 'Anomalies',
  },
  leads: {
    simple: 'What to investigate next',
    short: 'Next steps',
    expert: 'Investigative Leads',
  },
};

/**
 * Six intuitive visual evidence categories grouped by what the evidence tells a reader.
 */
export const VISUAL_EVIDENCE_GROUPS = [
  {
    id: 'CONVERSATIONS',
    label: 'Conversations',
    shortDesc: 'Online chats, emails & newsgroup posts',
    iconKey: 'message',
    accent: 'text-sky-300 bg-sky-950/50 border-sky-800/70 hover:border-sky-500/80',
    iconBg: 'bg-sky-950 border-sky-800/80 text-sky-400',
  },
  {
    id: 'INTERNET_ACTIVITY',
    label: 'Internet activity',
    shortDesc: 'Visited sites, cookies & web cache',
    iconKey: 'globe',
    accent: 'text-cyan-300 bg-cyan-950/50 border-cyan-800/70 hover:border-cyan-500/80',
    iconBg: 'bg-cyan-950 border-cyan-800/80 text-cyan-400',
  },
  {
    id: 'FILE_TRACES',
    label: 'File activity traces',
    shortDesc: 'File references, documents, photos & audio',
    iconKey: 'folder',
    accent: 'text-purple-300 bg-purple-950/50 border-purple-800/70 hover:border-purple-500/80',
    iconBg: 'bg-purple-950 border-purple-800/80 text-purple-400',
  },
  {
    id: 'NETWORK_ACTIVITY',
    label: 'Network activity',
    shortDesc: 'Recorded network traffic & host settings',
    iconKey: 'network',
    accent: 'text-indigo-300 bg-indigo-950/50 border-indigo-800/70 hover:border-indigo-500/80',
    iconBg: 'bg-indigo-950 border-indigo-800/80 text-indigo-400',
  },
  {
    id: 'COMPUTER_TRACES',
    label: 'Computer activity traces',
    shortDesc: 'Logins, system logs, settings & commands',
    iconKey: 'cpu',
    accent: 'text-emerald-300 bg-emerald-950/50 border-emerald-800/70 hover:border-emerald-500/80',
    iconBg: 'bg-emerald-950 border-emerald-800/80 text-emerald-400',
  },
  {
    id: 'STORAGE_DEVICES',
    label: 'Storage devices',
    shortDesc: 'Disk image records & acquisition logs',
    iconKey: 'harddrive',
    accent: 'text-amber-300 bg-amber-950/50 border-amber-800/70 hover:border-amber-500/80',
    iconBg: 'bg-amber-950 border-amber-800/80 text-amber-400',
  },
];

export function classifyEvidenceToVisualGroup(ev) {
  const meta = ev?.extracted_metadata || {};
  const det = String(meta.detected_type || ev?.file_type || '').toUpperCase();
  const fname = String(ev?.file_name || '').toLowerCase();

  if (det === 'MIRC_LOG' || det === 'OUTLOOK_EXPRESS_DBX' || fname.endsWith('.dbx')) {
    return 'CONVERSATIONS';
  }
  if (
    det === 'IE_INDEX_DAT' ||
    det === 'IE_COOKIE_TEXT' ||
    det === 'INTERNET_SHORTCUT_URL' ||
    det === 'BOOKMARK_FILE' ||
    fname === 'index.dat' ||
    fname.endsWith('.url')
  ) {
    return 'INTERNET_ACTIVITY';
  }
  if (
    det === 'PCAP_CAPTURE' ||
    fname === 'interception' ||
    fname === 'hosts' ||
    fname === 'resolv.conf'
  ) {
    return 'NETWORK_ACTIVITY';
  }
  if (
    det === 'ACQUISITION_LOG' ||
    fname === 'schardt.log' ||
    fname === 'case-summary.txt' ||
    fname.match(/\.(00[1-9]|raw|dd|e01)$/)
  ) {
    return 'STORAGE_DEVICES';
  }
  if (
    det === 'WINDOWS_REGISTRY_HIVE' ||
    det === 'WINDOWS_REGISTRY_TX_LOG' ||
    det === 'INI_CONFIG' ||
    det === 'LOG' ||
    det === 'EXECUTABLE_PE' ||
    fname === 'auth.log' ||
    fname === 'syslog' ||
    fname === '.bash_history' ||
    fname === 'passwd' ||
    fname === 'group' ||
    fname === 'status' ||
    fname.endsWith('.ini') ||
    fname.endsWith('.dat') ||
    fname.endsWith('.log')
  ) {
    return 'COMPUTER_TRACES';
  }
  return 'FILE_TRACES';
}

export function computeVisualCategoryStats(evidenceList = []) {
  const counts = {};
  for (const g of VISUAL_EVIDENCE_GROUPS) counts[g.id] = 0;
  for (const ev of evidenceList) {
    const gid = classifyEvidenceToVisualGroup(ev);
    counts[gid] = (counts[gid] || 0) + 1;
  }
  return VISUAL_EVIDENCE_GROUPS.map((g) => ({
    ...g,
    count: counts[g.id] || 0,
  }));
}

/**
 * Concise 1–2 sentence layperson case headline (no jargon required).
 */
export function getLaypersonCaseIntro(activeCase, metrics = {}) {
  const num = activeCase?.case_number || '';
  if (num === 'CASE-2026-UBUNTU-BENCHMARK-003') {
    return 'This case examines saved logs and files from a Linux computer to see who logged in, what commands were typed, and whether anything looked unusual.';
  }
  if (num === 'CASE-2004-NIST-SCHARDT-004') {
    return 'This case examines saved browser records, chat logs, emails, computer settings, and network traffic from a Windows computer to find notable clues worth human review.';
  }
  return activeCase?.description || `This case reviews ${metrics.totalEvidence || 0} saved computer records to highlight notable connections and next steps.`;
}

/**
 * Non-destructive layperson helper for simplifying technical abbreviations in Simplified View titles.
 * Technical text is always preserved verbatim in Expert View / tooltips.
 */
export function getSimpleTextPreview(text, maxSentences = 2) {
  if (!text) return '';
  let s = String(text)
    .replace(/\bSSH\b/g, 'remote connection (SSH)')
    .replace(/\bPCAP\b/g, 'network recording (PCAP)')
    .replace(/\bmIRC\b/g, 'online chat (mIRC)')
    .replace(/\bIRC\b/g, 'online chat')
    .replace(/\bLNK\b/g, 'file reference')
    .replace(/\bDBX\b/g, 'email/newsgroup file')
    .replace(/\bIE\b/g, 'web browser')
    .replace(/\bTypedURLs\b/g, 'typed website addresses')
    .replace(/\bRegistry\b/g, 'computer settings')
    .replace(/\bfile:\/\/\b/g, 'remote file link ');
  const sentences = s.match(/[^.!?]+[.!?]+|[^.!?]+$/g);
  if (sentences && sentences.length > maxSentences) {
    return sentences.slice(0, maxSentences).join(' ').trim();
  }
  return s.trim();
}
