/**
 * Data-driven Knowledge Graph presentation helpers, friendly labels,
 * category mappings, and metadata-derived forensic explainer builders.
 *
 * Strictly derives every label, count, and explanation from actual
 * backend entity and relationship metadata without hardcoded case narratives.
 */

export const ENTITY_TYPE_META = {
  USER_ACCOUNT: {
    friendlyLabel: 'User Account',
    iconKey: 'user',
    domain: 'USER',
    nodeBg: '#064e3b',
    nodeBorder: '#10b981',
    nodeText: '#6ee7b7',
    badgeClass: 'bg-emerald-950/90 text-emerald-300 border-emerald-800',
    whatIsDefault: 'An operating system or application user account referenced in system records.',
  },
  PERSON: {
    friendlyLabel: 'Person / Identity',
    iconKey: 'user',
    domain: 'USER',
    nodeBg: '#064e3b',
    nodeBorder: '#10b981',
    nodeText: '#6ee7b7',
    badgeClass: 'bg-emerald-950/90 text-emerald-300 border-emerald-800',
    whatIsDefault: 'An identity record associated with one or more extracted accounts or identifiers.',
  },
  ACCOUNT: {
    friendlyLabel: 'Account Identifier',
    iconKey: 'user',
    domain: 'USER',
    nodeBg: '#083344',
    nodeBorder: '#06b6d4',
    nodeText: '#67e8f9',
    badgeClass: 'bg-cyan-950/90 text-cyan-300 border-cyan-800',
    whatIsDefault: 'A service or communication account identifier extracted from case evidence.',
  },
  USER_GROUP: {
    friendlyLabel: 'Permission Group',
    iconKey: 'users',
    domain: 'USER',
    nodeBg: '#052e16',
    nodeBorder: '#22c55e',
    nodeText: '#86efac',
    badgeClass: 'bg-green-950/90 text-green-300 border-green-800',
    whatIsDefault: 'A system permission group defining shared access or administrative membership.',
  },
  UID: {
    friendlyLabel: 'Numeric User ID',
    iconKey: 'hash',
    domain: 'USER',
    nodeBg: '#0f172a',
    nodeBorder: '#94a3b8',
    nodeText: '#e2e8f0',
    badgeClass: 'bg-slate-900 text-slate-300 border-slate-700',
    whatIsDefault: 'A numeric user identifier (UID) mapped to an account in system configuration.',
  },
  HOSTNAME: {
    friendlyLabel: 'Computer / Host',
    iconKey: 'server',
    domain: 'NETWORK',
    nodeBg: '#1e1b4b',
    nodeBorder: '#818cf8',
    nodeText: '#c7d2fe',
    badgeClass: 'bg-indigo-950/90 text-indigo-300 border-indigo-800',
    whatIsDefault: 'A host or computer name observed in host mapping tables or system logs.',
  },
  IP_ADDRESS: {
    friendlyLabel: 'Network Address (IP)',
    iconKey: 'globe',
    domain: 'NETWORK',
    nodeBg: '#164e63',
    nodeBorder: '#14b8a6',
    nodeText: '#5eead4',
    badgeClass: 'bg-teal-950/90 text-teal-300 border-teal-800',
    whatIsDefault: 'An IP address referenced in host configuration, DNS settings, or commands.',
  },
  DIRECTORY: {
    friendlyLabel: 'Folder / Directory',
    iconKey: 'folder',
    domain: 'FILESYSTEM',
    nodeBg: '#4a044e',
    nodeBorder: '#d946ef',
    nodeText: '#f5d0fe',
    badgeClass: 'bg-fuchsia-950/90 text-fuchsia-300 border-fuchsia-800',
    whatIsDefault: 'A filesystem directory recorded in account configuration or filesystem listings.',
  },
  FILE_ARTIFACT: {
    friendlyLabel: 'File / Artifact',
    iconKey: 'file',
    domain: 'FILESYSTEM',
    nodeBg: '#3b0764',
    nodeBorder: '#a855f7',
    nodeText: '#d8b4fe',
    badgeClass: 'bg-purple-950/90 text-purple-300 border-purple-800',
    whatIsDefault: 'A file or path entry observed in filesystem listings or referenced by commands.',
  },
  EVIDENCE: {
    friendlyLabel: 'Evidence File',
    iconKey: 'file',
    domain: 'FILESYSTEM',
    nodeBg: '#3b0764',
    nodeBorder: '#a855f7',
    nodeText: '#d8b4fe',
    badgeClass: 'bg-purple-950/90 text-purple-300 border-purple-800',
    whatIsDefault: 'An ingested evidence artifact preserved for forensic analysis.',
  },
  SHELL_COMMAND: {
    friendlyLabel: 'Recorded Command',
    iconKey: 'terminal',
    domain: 'COMMAND',
    nodeBg: '#0c4a6e',
    nodeBorder: '#38bdf8',
    nodeText: '#bae6fd',
    badgeClass: 'bg-sky-950/90 text-sky-300 border-sky-800',
    whatIsDefault: 'A shell or privilege-escalation command recorded in local history or audit logs.',
  },
  PROCESS_SERVICE: {
    friendlyLabel: 'Service / Process',
    iconKey: 'cpu',
    domain: 'SYSTEM',
    nodeBg: '#172554',
    nodeBorder: '#60a5fa',
    nodeText: '#bfdbfe',
    badgeClass: 'bg-blue-950/90 text-blue-300 border-blue-800',
    whatIsDefault: 'A system daemon, background service, or process instance recorded in logs.',
  },
  SOFTWARE_PACKAGE: {
    friendlyLabel: 'Installed Package',
    iconKey: 'package',
    domain: 'SYSTEM',
    nodeBg: '#312e81',
    nodeBorder: '#a78bfa',
    nodeText: '#ddd6fe',
    badgeClass: 'bg-violet-950/90 text-violet-300 border-violet-800',
    whatIsDefault: 'A software package recorded in system package management metadata.',
  },
  HARDWARE_EVENT: {
    friendlyLabel: 'USB / Hardware Event',
    iconKey: 'usb',
    domain: 'SYSTEM',
    nodeBg: '#451a03',
    nodeBorder: '#f59e0b',
    nodeText: '#fcd34d',
    badgeClass: 'bg-amber-950/90 text-amber-300 border-amber-800',
    whatIsDefault: 'A kernel-level hardware or peripheral device notification recorded in system logs.',
  },
  DEVICE: {
    friendlyLabel: 'Hardware Device',
    iconKey: 'smartphone',
    domain: 'SYSTEM',
    nodeBg: '#451a03',
    nodeBorder: '#f59e0b',
    nodeText: '#fcd34d',
    badgeClass: 'bg-amber-950/90 text-amber-300 border-amber-800',
    whatIsDefault: 'A physical or virtual device identifier observed in case evidence.',
  },
  LOCATION: {
    friendlyLabel: 'Location',
    iconKey: 'mappin',
    domain: 'NETWORK',
    nodeBg: '#4c0519',
    nodeBorder: '#f43f5e',
    nodeText: '#fda4af',
    badgeClass: 'bg-rose-950/90 text-rose-300 border-rose-800',
    whatIsDefault: 'A geographic coordinate or location marker extracted from metadata.',
  },
  EVENT: {
    friendlyLabel: 'System Event',
    iconKey: 'calendar',
    domain: 'SYSTEM',
    nodeBg: '#172554',
    nodeBorder: '#3b82f6',
    nodeText: '#93c5fd',
    badgeClass: 'bg-blue-950/90 text-blue-300 border-blue-800',
    whatIsDefault: 'A discrete timestamped or sequential event extracted from evidence.',
  },
  ORGANIZATION: {
    friendlyLabel: 'Organization',
    iconKey: 'users',
    domain: 'USER',
    nodeBg: '#1e1b4b',
    nodeBorder: '#6366f1',
    nodeText: '#a5b4fc',
    badgeClass: 'bg-indigo-950/90 text-indigo-300 border-indigo-800',
    whatIsDefault: 'An organizational entity referenced across case records.',
  },
  FILE: {
    friendlyLabel: 'File / Shortcut',
    iconKey: 'file',
    domain: 'FILESYSTEM',
    nodeBg: '#3b0764',
    nodeBorder: '#a855f7',
    nodeText: '#d8b4fe',
    badgeClass: 'bg-purple-950/90 text-purple-300 border-purple-800',
    whatIsDefault: 'A file or Windows shortcut (.lnk) path referenced in case artifacts (reference != execution proof).',
  },
  STORAGE_VOLUME: {
    friendlyLabel: 'Storage Volume',
    iconKey: 'package',
    domain: 'FILESYSTEM',
    nodeBg: '#2e1065',
    nodeBorder: '#8b5cf6',
    nodeText: '#ddd6fe',
    badgeClass: 'bg-violet-950/90 text-violet-300 border-violet-800',
    whatIsDefault: 'A storage volume serial referenced by Windows shortcuts.',
  },
  APPLICATION: {
    friendlyLabel: 'Application',
    iconKey: 'cpu',
    domain: 'SYSTEM',
    nodeBg: '#172554',
    nodeBorder: '#60a5fa',
    nodeText: '#bfdbfe',
    badgeClass: 'bg-blue-950/90 text-blue-300 border-blue-800',
    whatIsDefault: 'An application or message store observed in user profile artifacts.',
  },
  REGISTRY_KEY: {
    friendlyLabel: 'Registry Key',
    iconKey: 'terminal',
    domain: 'SYSTEM',
    nodeBg: '#1e1b4b',
    nodeBorder: '#818cf8',
    nodeText: '#c7d2fe',
    badgeClass: 'bg-indigo-950/90 text-indigo-300 border-indigo-800',
    whatIsDefault: 'A Windows Registry key (key last-write time does not equal value modification time).',
  },
  DOMAIN: {
    friendlyLabel: 'Web Domain',
    iconKey: 'globe',
    domain: 'NETWORK',
    nodeBg: '#083344',
    nodeBorder: '#06b6d4',
    nodeText: '#67e8f9',
    badgeClass: 'bg-cyan-950/90 text-cyan-300 border-cyan-800',
    whatIsDefault: 'A domain referenced in browser history, cookies, or TypedURLs (not mapped to IP without DNS evidence).',
  },
  URL: {
    friendlyLabel: 'URL Reference',
    iconKey: 'globe',
    domain: 'NETWORK',
    nodeBg: '#0c4a6e',
    nodeBorder: '#38bdf8',
    nodeText: '#bae6fd',
    badgeClass: 'bg-sky-950/90 text-sky-300 border-sky-800',
    whatIsDefault: 'A URL recorded in browser history or registry TypedURLs.',
  },
  NETWORK_ENDPOINT: {
    friendlyLabel: 'Network Endpoint',
    iconKey: 'server',
    domain: 'NETWORK',
    nodeBg: '#164e63',
    nodeBorder: '#2dd4bf',
    nodeText: '#99f6e4',
    badgeClass: 'bg-teal-950/90 text-teal-300 border-teal-800',
    whatIsDefault: 'An IP:port endpoint observed in PCAP packet capture records.',
  },
  NETWORK_CONVERSATION: {
    friendlyLabel: 'PCAP Conversation',
    iconKey: 'server',
    domain: 'NETWORK',
    nodeBg: '#134e4a',
    nodeBorder: '#14b8a6',
    nodeText: '#5eead4',
    badgeClass: 'bg-teal-950/90 text-teal-300 border-teal-800',
    whatIsDefault: 'An aggregated network flow summary observed in classic PCAP capture.',
  },
  IRC_CHANNEL: {
    friendlyLabel: 'IRC Channel',
    iconKey: 'users',
    domain: 'USER',
    nodeBg: '#064e3b',
    nodeBorder: '#34d399',
    nodeText: '#a7f3d0',
    badgeClass: 'bg-emerald-950/90 text-emerald-300 border-emerald-800',
    whatIsDefault: 'An IRC chat channel documented in mIRC logs (timestamps have unknown local timezone).',
  },
  IRC_NICKNAME: {
    friendlyLabel: 'IRC Nickname',
    iconKey: 'user',
    domain: 'USER',
    nodeBg: '#052e16',
    nodeBorder: '#22c55e',
    nodeText: '#86efac',
    badgeClass: 'bg-green-950/90 text-green-300 border-green-800',
    whatIsDefault: 'An IRC handle recorded in mIRC logs (does NOT prove real-world identity).',
  },
  NEWSGROUP: {
    friendlyLabel: 'Newsgroup Store',
    iconKey: 'file',
    domain: 'COMMAND',
    nodeBg: '#451a03',
    nodeBorder: '#f59e0b',
    nodeText: '#fcd34d',
    badgeClass: 'bg-amber-950/90 text-amber-300 border-amber-800',
    whatIsDefault: 'An Outlook Express newsgroup DBX store (presence does NOT prove user authorship).',
  },
  DEFAULT: {
    friendlyLabel: 'Forensic Entity',
    iconKey: 'tag',
    domain: 'SYSTEM',
    nodeBg: '#0f172a',
    nodeBorder: '#64748b',
    nodeText: '#cbd5e1',
    badgeClass: 'bg-slate-900 text-slate-300 border-slate-700',
    whatIsDefault: 'A canonical identifier extracted from structured case artifacts.',
  },
};

export const RELATIONSHIP_META = {
  MEMBER_OF: {
    friendlyLabel: 'Member of group',
    shortLabel: 'member of',
    tooltip: 'Group configuration lists this account as an assigned member.',
    domain: 'USER',
    notable: false,
  },
  HAS_UID: {
    friendlyLabel: 'Assigned user ID',
    shortLabel: 'has UID',
    tooltip: 'Account configuration assigns this numeric user ID to the account.',
    domain: 'USER',
    notable: false,
  },
  USER_HOME_DIRECTORY: {
    friendlyLabel: 'Assigned home folder',
    shortLabel: 'home folder',
    tooltip: 'Account configuration assigns this folder as the user home directory.',
    domain: 'USER',
    notable: false,
  },
  AUTHENTICATED_VIA: {
    friendlyLabel: 'Logged in via service',
    shortLabel: 'logged in via',
    tooltip: 'Authentication logs record an accepted login through this service.',
    domain: 'AUTH',
    notable: true,
  },
  FAILED_AUTHENTICATION: {
    friendlyLabel: 'Failed login attempt',
    shortLabel: 'failed login via',
    tooltip: 'Authentication logs record a rejected password/login attempt via this service.',
    domain: 'AUTH',
    notable: true,
    restrainedHighlight: true,
  },
  EXECUTED_VIA_SUDO: {
    friendlyLabel: 'Invoked with sudo',
    shortLabel: 'sudo invoked',
    tooltip: 'Privilege-escalation audit log records this command being invoked through sudo.',
    domain: 'AUTH',
    notable: true,
  },
  EXECUTED_SHELL_COMMAND: {
    friendlyLabel: 'Recorded shell command',
    shortLabel: 'ran command',
    tooltip: 'Shell history lists this command under the user profile (undated unless timestamps are logged).',
    domain: 'USER',
    notable: false,
  },
  COMMAND_REFERENCES_FILE: {
    friendlyLabel: 'Referenced file or folder',
    shortLabel: 'references',
    tooltip: 'The recorded command includes this file or folder name as an argument.',
    domain: 'FILESYSTEM',
    notable: false,
  },
  CORRELATED_EXECUTION: {
    friendlyLabel: 'Aligns with sudo audit entry',
    shortLabel: 'aligns with sudo',
    tooltip: 'Dual-source correlation: shell history command aligns with a logged sudo invocation.',
    domain: 'USER',
    notable: true,
  },
  TARGETED_REMOTE_HOST: {
    friendlyLabel: 'Command targets network host',
    shortLabel: 'targets host IP',
    tooltip: 'Dual-source correlation: command references an IP address defined in host mapping tables.',
    domain: 'NETWORK',
    notable: true,
  },
  RESOLVES_TO: {
    friendlyLabel: 'Maps IP to host name',
    shortLabel: 'resolves to',
    tooltip: 'Static host resolution entry maps this IP address to a host name.',
    domain: 'NETWORK',
    notable: false,
  },
  CONFIGURED_NAMESERVER: {
    friendlyLabel: 'Configured DNS server',
    shortLabel: 'uses DNS',
    tooltip: 'Resolver configuration designates this IP address as a DNS nameserver.',
    domain: 'NETWORK',
    notable: false,
  },
  INSTALLED_PACKAGE: {
    friendlyLabel: 'Installed software package',
    shortLabel: 'installed pkg',
    tooltip: 'Package database records this software package as installed on the system.',
    domain: 'SYSTEM',
    notable: false,
  },
  STARTED_SERVICE: {
    friendlyLabel: 'Started system service',
    shortLabel: 'started service',
    tooltip: 'System logs record the host service manager starting this service.',
    domain: 'SYSTEM',
    notable: false,
  },
  RECORDED_KERNEL_EVENT: {
    friendlyLabel: 'Recorded hardware event',
    shortLabel: 'kernel event',
    tooltip: 'Kernel log on the host recorded this hardware or device attachment notice.',
    domain: 'SYSTEM',
    notable: true,
  },
  SHORTCUT_REFERENCES_FILE: {
    friendlyLabel: 'Shortcut references file',
    shortLabel: 'refs file',
    tooltip: 'LNK shortcut points to this target file path (does NOT prove execution).',
    domain: 'FILESYSTEM',
    notable: false,
  },
  SHORTCUT_REFERENCES_VOLUME: {
    friendlyLabel: 'Shortcut references volume',
    shortLabel: 'refs volume',
    tooltip: 'LNK shortcut records this storage volume serial.',
    domain: 'FILESYSTEM',
    notable: false,
  },
  SHARED_VOLUME_REFERENCE: {
    friendlyLabel: 'Shared volume reference (inferred)',
    shortLabel: 'shared volume',
    tooltip: 'Two distinct shortcut files reference the same volume serial.',
    domain: 'FILESYSTEM',
    notable: true,
  },
  CROSS_ARTIFACT_FILE_REFERENCE: {
    friendlyLabel: 'Cross-artifact file reference (inferred)',
    shortLabel: 'cross-artifact file',
    tooltip: 'Path referenced independently in both a Windows .lnk shortcut and IE history index.dat.',
    domain: 'FILESYSTEM',
    notable: true,
  },
  URL_BELONGS_TO_DOMAIN: {
    friendlyLabel: 'URL belongs to domain',
    shortLabel: 'belongs to',
    tooltip: 'Parsed domain extracted verbatim from URL entry.',
    domain: 'NETWORK',
    notable: false,
  },
  CONVERSATION_USES_ENDPOINT: {
    friendlyLabel: 'Conversation uses endpoint',
    shortLabel: 'uses endpoint',
    tooltip: 'PCAP conversation summary involves this IP:port endpoint.',
    domain: 'NETWORK',
    notable: false,
  },
  IRC_MESSAGE_IN_CHANNEL: {
    friendlyLabel: 'IRC activity in channel',
    shortLabel: 'in channel',
    tooltip: 'Nickname recorded messages/actions in this IRC channel.',
    domain: 'USER',
    notable: false,
  },
  IRC_NICKNAME_CHANGED_TO: {
    friendlyLabel: 'IRC nickname change',
    shortLabel: 'nick changed',
    tooltip: 'Observed IRC nick change line inside mIRC session log.',
    domain: 'USER',
    notable: true,
  },
  REGISTRY_VALUE_REFERENCES_URL: {
    friendlyLabel: 'Registry value references URL',
    shortLabel: 'refs URL',
    tooltip: 'Registry key value (e.g., TypedURLs) stores this URL string.',
    domain: 'SYSTEM',
    notable: true,
  },
};

  // Restore DIRECTORY_CONTAINS_FILE entry accidentally replaced above
  RELATIONSHIP_META.DIRECTORY_CONTAINS_FILE = {
    friendlyLabel: 'Contains file or folder',
    shortLabel: 'contains',
    tooltip: 'Filesystem listing documents this file or subfolder inside the parent directory.',
    domain: 'FILESYSTEM',
    notable: false,
  };

export const INVESTIGATION_CATEGORIES = [
  {
    id: 'USER_ACTIVITY',
    title: 'User Activity',
    description: 'User accounts, group permissions, numeric IDs, and recorded terminal commands.',
    iconKey: 'user',
    accentBorder: 'border-emerald-800/70 hover:border-emerald-500/70',
    accentText: 'text-emerald-300',
    accentBg: 'bg-emerald-950/50',
  },
  {
    id: 'AUTHENTICATION_ACTIVITY',
    title: 'Authentication Activity',
    description: 'Accepted and failed login records, SSH sessions, and sudo privilege invocations.',
    iconKey: 'key',
    accentBorder: 'border-amber-800/70 hover:border-amber-500/70',
    accentText: 'text-amber-300',
    accentBg: 'bg-amber-950/40',
  },
  {
    id: 'NETWORK_ACTIVITY',
    title: 'Network Activity',
    description: 'IP addresses, host name mappings, DNS servers, and network-targeting commands.',
    iconKey: 'globe',
    accentBorder: 'border-teal-800/70 hover:border-teal-500/70',
    accentText: 'text-teal-300',
    accentBg: 'bg-teal-950/50',
  },
  {
    id: 'SYSTEM_ACTIVITY',
    title: 'System Activity',
    description: 'Hosts, background services, installed packages, and kernel hardware notifications.',
    iconKey: 'cpu',
    accentBorder: 'border-blue-800/70 hover:border-blue-500/70',
    accentText: 'text-blue-300',
    accentBg: 'bg-blue-950/50',
  },
  {
    id: 'FILE_ACTIVITY',
    title: 'File Activity',
    description: 'Directories, filesystem files, home folders, and file arguments in commands.',
    iconKey: 'folder',
    accentBorder: 'border-purple-800/70 hover:border-purple-500/70',
    accentText: 'text-purple-300',
    accentBg: 'bg-purple-950/50',
  },
];

export function getCanonicalEntityType(node) {
  return String(node?.entity_type || node?.type || node?.label || 'DEFAULT').toUpperCase();
}

export function getEntityMeta(nodeOrType) {
  const rawType = typeof nodeOrType === 'string' ? nodeOrType : getCanonicalEntityType(nodeOrType);
  const direct = ENTITY_TYPE_META[rawType] || ENTITY_TYPE_META.DEFAULT;
  if (typeof nodeOrType === 'object' && nodeOrType) {
    const nameLower = String(nodeOrType.name || nodeOrType.id || '').toLowerCase();
    if (rawType === 'HARDWARE_EVENT' && nameLower.includes('usb')) {
      return { ...direct, friendlyLabel: 'USB Device Event', iconKey: 'usb' };
    }
    if (rawType === 'PROCESS_SERVICE' && nameLower.includes('auth')) {
      return { ...direct, friendlyLabel: 'Authentication Service' };
    }
  }
  return direct;
}

export function getFriendlyEntityDisplay(node) {
  const id = String(node?.name || node?.id || '');
  const canonicalType = getCanonicalEntityType(node);
  if (canonicalType === 'UID' && /^\d+$/.test(id)) {
    return `UID ${id}`;
  }
  if (canonicalType === 'DIRECTORY' || canonicalType === 'FILE_ARTIFACT') {
    const parts = id.split('/').filter(Boolean);
    if (parts.length > 2) {
      return `${parts[parts.length - 1]} (${id})`;
    }
  }
  return id;
}

export function getCompactNodeLabel(node) {
  const id = String(node?.name || node?.id || '');
  const canonicalType = getCanonicalEntityType(node);
  if (canonicalType === 'UID' && /^\d+$/.test(id)) {
    return `UID ${id}`;
  }
  if ((canonicalType === 'DIRECTORY' || canonicalType === 'FILE_ARTIFACT') && id.includes('/')) {
    const parts = id.split('/').filter(Boolean);
    if (parts.length > 3) {
      return `.../${parts[parts.length - 2]}/${parts[parts.length - 1]}`;
    }
  }
  return id;
}

export function getRelationshipMeta(relOrType) {
  const rtype =
    typeof relOrType === 'string'
      ? relOrType.toUpperCase()
      : String(relOrType?.relationship_type || relOrType?.relationship || relOrType?.type || 'ASSOCIATED_WITH').toUpperCase();
  if (RELATIONSHIP_META[rtype]) {
    return { rtype, ...RELATIONSHIP_META[rtype] };
  }
  const readable = rtype.replace(/_/g, ' ').toLowerCase();
  return {
    rtype,
    friendlyLabel: readable.charAt(0).toUpperCase() + readable.slice(1),
    shortLabel: readable,
    tooltip: 'Forensic connection extracted from case evidence.',
    domain: 'SYSTEM',
    notable: false,
    restrainedHighlight: false,
  };
}

export function edgeMatchesCategory(edge, categoryId) {
  if (!categoryId || categoryId === 'ALL') return true;
  const rtype = String(edge?.relationship_type || edge?.relationship || edge?.type || '').toUpperCase();
  const cat = String(edge?.category || '').toUpperCase();
  switch (categoryId) {
    case 'USER_ACTIVITY':
      return ['IDENTITY', 'IRC', 'COMMUNICATION'].includes(cat) || [
        'MEMBER_OF',
        'HAS_UID',
        'USER_HOME_DIRECTORY',
        'EXECUTED_SHELL_COMMAND',
        'COMMAND_REFERENCES_FILE',
        'EXECUTED_VIA_SUDO',
        'CORRELATED_EXECUTION',
        'IRC_MESSAGE_IN_CHANNEL',
        'IRC_NICKNAME_CHANGED_TO',
      ].includes(rtype);
    case 'AUTHENTICATION_ACTIVITY':
      return cat === 'AUTHENTICATION' || [
        'AUTHENTICATED_VIA',
        'FAILED_AUTHENTICATION',
        'EXECUTED_VIA_SUDO',
        'CORRELATED_EXECUTION',
      ].includes(rtype);
    case 'NETWORK_ACTIVITY':
      return ['NETWORK', 'WEB'].includes(cat) || [
        'RESOLVES_TO',
        'CONFIGURED_NAMESERVER',
        'TARGETED_REMOTE_HOST',
        'COMMAND_REFERENCES_IP',
        'URL_BELONGS_TO_DOMAIN',
        'CONVERSATION_USES_ENDPOINT',
      ].includes(rtype);
    case 'SYSTEM_ACTIVITY':
      return ['PACKAGE', 'SYSTEM', 'REGISTRY'].includes(cat) || [
        'INSTALLED_PACKAGE',
        'STARTED_SERVICE',
        'RECORDED_KERNEL_EVENT',
        'REGISTRY_VALUE_REFERENCES_URL',
      ].includes(rtype);
    case 'FILE_ACTIVITY':
      return ['FILESYSTEM', 'CROSS_ARTIFACT'].includes(cat) || [
        'DIRECTORY_CONTAINS_FILE',
        'COMMAND_REFERENCES_FILE',
        'USER_HOME_DIRECTORY',
        'LOCATED_IN_DIRECTORY',
        'SHORTCUT_REFERENCES_FILE',
        'SHORTCUT_REFERENCES_VOLUME',
        'SHARED_VOLUME_REFERENCE',
        'CROSS_ARTIFACT_FILE_REFERENCE',
      ].includes(rtype);
    default:
      return true;
  }
}

export function nodeMatchesCategory(node, categoryId, edges = []) {
  if (!categoryId || categoryId === 'ALL') return true;
  const ctype = getCanonicalEntityType(node);
  const nodeId = String(node?.id);
  const hasMatchingEdge = edges.some(
    (e) =>
      (String(e.source || e.source_id) === nodeId || String(e.target || e.target_id) === nodeId) &&
      edgeMatchesCategory(e, categoryId)
  );
  if (hasMatchingEdge) return true;

  switch (categoryId) {
    case 'USER_ACTIVITY':
      return ['USER_ACCOUNT', 'USER_GROUP', 'UID', 'SHELL_COMMAND', 'PERSON', 'ACCOUNT', 'IRC_CHANNEL', 'IRC_NICKNAME'].includes(ctype);
    case 'AUTHENTICATION_ACTIVITY':
      return ctype === 'PROCESS_SERVICE' && String(node?.name || node?.id || '').toLowerCase().includes('sshd');
    case 'NETWORK_ACTIVITY':
      return ['IP_ADDRESS', 'HOSTNAME', 'LOCATION', 'DOMAIN', 'URL', 'NETWORK_ENDPOINT', 'NETWORK_CONVERSATION'].includes(ctype);
    case 'SYSTEM_ACTIVITY':
      return ['SOFTWARE_PACKAGE', 'PROCESS_SERVICE', 'HARDWARE_EVENT', 'DEVICE', 'HOSTNAME', 'EVENT', 'APPLICATION', 'REGISTRY_KEY', 'NEWSGROUP'].includes(ctype);
    case 'FILE_ACTIVITY':
      return ['DIRECTORY', 'FILE_ARTIFACT', 'FILE', 'STORAGE_VOLUME', 'EVIDENCE'].includes(ctype);
    default:
      return true;
  }
}

/**
 * Generates grounded, non-speculative explanations strictly from actual record metadata.
 */
export function buildElementExplanation(element, elementType, allEdges = [], nodesById = {}) {
  if (!element) return null;

  const resolveEntityName = (idOrVal) => {
    const k = String(idOrVal || '');
    const node = nodesById?.[k];
    if (node && (node.name || node.id)) return String(node.name || node.id);
    return k;
  };

  if (elementType === 'node') {
    const canonicalType = getCanonicalEntityType(element);
    const meta = getEntityMeta(element);
    const identifier = String(element.name || element.id || 'Unknown');
    const sourceArtifact = element.source_artifact || element.properties?.source_artifact || '';
    const lineRef = element.line_reference || element.properties?.line_reference || '';
    const notes = element.properties?.notes || '';
    const normalizedValue = element.normalized_value || element.properties?.normalized_value || '';
    const verificationStatus = element.properties?.verification_status || 'VERIFIED';

    const connectedEdges = allEdges.filter(
      (e) => String(e.source || e.source_id) === String(element.id) || String(e.target || e.target_id) === String(element.id)
    );

    const sourceLocation = sourceArtifact
      ? `${sourceArtifact}${lineRef ? ` (${lineRef})` : ''}`
      : 'Not specified on entity record';

    const relevanceParts = [];
    if (connectedEdges.length > 0) {
      relevanceParts.push(
        `Participates in ${connectedEdges.length} verified forensic relationship${connectedEdges.length === 1 ? '' : 's'} across the case evidence.`
      );
    } else {
      relevanceParts.push(
        'Cataloged as a canonical artifact or reference entity extracted from structured case records.'
      );
    }

    const establishedParts = [];
    if (notes) {
      establishedParts.push(notes + (notes.endsWith('.') ? '' : '.'));
    } else {
      establishedParts.push(
        `This ${meta.friendlyLabel.toLowerCase()} ("${identifier}") appears verbatim in ${sourceArtifact || 'case evidence'}.`
      );
    }
    if (normalizedValue && normalizedValue !== identifier) {
      establishedParts.push(`Normalized identifier value: ${normalizedValue}.`);
    }

    let unknowns =
      'Artifact extraction confirms that this identifier is present in the recorded source file, but does not by itself prove user intent, external attribution, or unlogged system state.';
    if (canonicalType === 'SHELL_COMMAND') {
      unknowns =
        'Presence of a command entry in local logs or history does not prove exit status, completion outcome, or remote system state without corroborating output or remote logs.';
    } else if (canonicalType === 'HARDWARE_EVENT') {
      unknowns =
        'Kernel hardware messages document a device event on the host, without udev serial numbers, mount points, or physical operator attribution.';
    } else if (canonicalType === 'IP_ADDRESS') {
      unknowns =
        'Local IP references document configuration or command arguments on this host; external ownership, routing, and remote session success cannot be established from local files alone.';
    }

    return {
      title: getFriendlyEntityDisplay(element),
      subtitle: `${meta.friendlyLabel} (${canonicalType})`,
      iconKey: meta.iconKey,
      classification: verificationStatus === 'VERIFIED' ? 'OBSERVED' : verificationStatus,
      confidenceLevel: element.properties?.confidence_level || (verificationStatus === 'VERIFIED' ? 'HIGH' : 'MODERATE'),
      whatIsThis: meta.whatIsDefault,
      whyRelevant: relevanceParts.join(' '),
      whatEstablished: establishedParts.join(' '),
      whatRemainsUnknown: unknowns,
      sourceArtifact: sourceArtifact || 'Not specified',
      lineReference: lineRef || 'Not specified',
      evidenceSource: sourceLocation,
      timestamp: element.timestamp_raw || element.timestamp || null,
      connectedEdges,
      supportingEvidence: connectedEdges.slice(0, 8).map((ce) => ({
        summary: `${resolveEntityName(ce.source)} → ${resolveEntityName(ce.target)} (${getRelationshipMeta(ce).friendlyLabel})`,
        evidenceSource: ce.evidence_source || `${ce.source_artifact || ''}:${ce.source_line_reference || ''}`,
        edge: ce,
      })),
    };
  }

  // Relationship explanation strictly derived from edge metadata
  const rMeta = getRelationshipMeta(element);
  const src = String(element.source || element.source_id || '');
  const tgt = String(element.target || element.target_id || '');
  const srcName = resolveEntityName(src);
  const tgtName = resolveEntityName(tgt);
  const classification = String(element.classification || 'OBSERVED').toUpperCase();
  const confidenceLevel = String(
    element.confidence_level || (element.confidence >= 0.99 ? 'HIGH' : element.confidence >= 0.7 ? 'MODERATE' : 'LOW')
  ).toUpperCase();
  const derivationMethod = element.derivation_method || (classification === 'INFERRED' ? 'DUAL_SOURCE_CORRELATION' : 'PARSED_ARTIFACT');
  const sourceArtifact = element.source_artifact || '';
  const lineRef = element.source_line_reference || '';
  const evidenceSource = element.evidence_source || (sourceArtifact ? `${sourceArtifact}${lineRef ? `:${lineRef}` : ''}` : 'Not specified');
  const timestampDisplay = element.timestamp_raw || element.timestamp || null;
  const description = element.description || rMeta.tooltip;

  let unknowns =
    classification === 'INFERRED'
      ? 'This relationship is inferred by correlating two separate artifacts. Treat it as an investigative link subject to corroboration from external or destination logs.'
      : 'Directly observed records establish only what is written in the referenced artifact line; unlogged execution outcomes, remote responses, and human operator intent remain unverified.';

  if (rMeta.rtype === 'FAILED_AUTHENTICATION') {
    unknowns =
      'Authentication logs record the failed attempt for the named account on this service, but if source client IP or upstream gateway logs are absent, the origin and operator remain unknown.';
  } else if (rMeta.rtype === 'TARGETED_REMOTE_HOST') {
    unknowns =
      'Correlates a recorded command target IP with host mapping metadata; without packet captures or logs from the remote host, actual connection establishment and data transfer remain unconfirmed.';
  } else if (rMeta.rtype === 'SHORTCUT_REFERENCES_FILE' || rMeta.rtype === 'SHORTCUT_REFERENCES_VOLUME') {
    unknowns =
      'A Windows shortcut (.lnk) referencing a file or volume does NOT prove the target file was executed or opened.';
  } else if (rMeta.rtype === 'SHARED_VOLUME_REFERENCE' || rMeta.rtype === 'CROSS_ARTIFACT_FILE_REFERENCE') {
    unknowns =
      'Inferred link created from matching identifiers across distinct artifacts; it highlights items worth examining together but does not prove causation or execution.';
  } else if (rMeta.rtype === 'IRC_MESSAGE_IN_CHANNEL' || rMeta.rtype === 'IRC_NICKNAME_CHANGED_TO') {
    unknowns =
      'An IRC nickname does not prove real-world identity, and mIRC timestamps reflect unknown local clock time (no UTC fabricated).';
  } else if (rMeta.rtype === 'REGISTRY_VALUE_REFERENCES_URL') {
    unknowns =
      'Registry key last-write timestamps apply to the key container, not necessarily to this individual value, and stored URLs do not prove sustained browsing.';
  } else if (rMeta.rtype === 'RECORDED_KERNEL_EVENT') {
    unknowns =
      'Documents a kernel hardware notification on the host only; does not establish which user physically connected the device, its serial/vendor details, or whether data was mounted or transferred.';
  } else if (!timestampDisplay) {
    unknowns = `${unknowns} No timestamp is recorded in the supporting artifact entry for this link.`;
  }

  const supportingList = Array.isArray(element.supporting_evidence) && element.supporting_evidence.length > 0
    ? element.supporting_evidence.map((item) => ({
        summary: item.evidence_source || `${item.artifact || ''}${item.line_reference ? `:${item.line_reference}` : ''}`,
        timestamp: item.timestamp || null,
      }))
    : [{ summary: evidenceSource, timestamp: timestampDisplay }];

  return {
    title: `${srcName} → ${tgtName}`,
    subtitle: `${rMeta.friendlyLabel} (${rMeta.rtype})`,
    iconKey: rMeta.restrainedHighlight ? 'alert' : 'link',
    classification,
    confidenceLevel,
    derivationMethod,
    whatIsThis: rMeta.tooltip,
    whyRelevant: `Connects "${srcName}" to "${tgtName}" under ${String(element.category || rMeta.domain).toLowerCase()} correlation via ${derivationMethod.replace(/_/g, ' ').toLowerCase()}.`,
    whatEstablished: description,
    whatRemainsUnknown: unknowns,
    sourceArtifact: sourceArtifact || evidenceSource,
    lineReference: lineRef || 'See source location',
    evidenceSource,
    timestamp: timestampDisplay,
    timestampIso: element.timestamp || null,
    supportingEvidence: supportingList,
  };
}
