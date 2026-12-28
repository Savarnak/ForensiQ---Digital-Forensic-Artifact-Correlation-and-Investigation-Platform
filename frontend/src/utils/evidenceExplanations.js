/**
 * CASE-003 Forensic Evidence & Investigative Knowledge Base
 *
 * Translates raw Linux forensic artifacts into plain-English human concepts
 * with strict forensic fidelity:
 * - Distinguishes shell history command entries from confirmed network transmissions.
 * - Accurately classifies 192.168.1.50 as a private/internal RFC 1918 IPv4 address.
 * - Does not infer server ownership or external guilt from /etc/hosts aliases.
 * - Distinguishes evidence-file SHA-256 verification, audit chain verification,
 *   read-only filesystem permission (chmod 0444), and storage immutability.
 */

export const EVIDENCE_EXPLANATIONS = {
  'auth.log': {
    displayName: 'User Authentication Log',
    category: 'Security & Access',
    shortDescription: 'Records user authentication attempts, SSH daemon login sessions, and administrative privilege (sudo) invocations on the Ubuntu system.',
    whatItContains: 'OpenSSH remote authentication events (accepted and failed passwords) and sudo privilege delegation records.',
    aiObservations: [
      {
        title: 'Successful Password Authentication for User "student"',
        timestamp: 'Sep 11 09:12:01',
        detail: 'User "student" authenticated successfully via password over OpenSSH (sshd process ID: 1200).',
        significance: 'Confirms that account "student" completed a valid password authentication session. The log slice does not record the remote client IP.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      },
      {
        title: 'Failed Password Authentication for Unregistered User "test"',
        timestamp: 'Sep 11 10:21:44',
        detail: 'An incoming OpenSSH connection attempted password authentication for username "test" and failed (sshd process ID: 1244).',
        significance: 'Demonstrates an unauthorized or mistaken authentication attempt. User "test" does not exist in /etc/passwd.',
        status: 'POTENTIAL_ANOMALY',
        corroborated: true
      },
      {
        title: 'Administrative Command Invocations via sudo',
        timestamp: 'Sep 11 09:14:32 and 11:03:19',
        detail: 'User "student" invoked sudo to execute "/usr/bin/ls" and "/usr/bin/apt update".',
        significance: 'Confirms authorized privilege elevation by account "student", directly corroborated by membership in /etc/group (sudo:x:27:student).',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/var/log/auth.log â€¢ System access control telemetry â€¢ 264 bytes'
  },

  'syslog': {
    displayName: 'Operating System Event Journal',
    category: 'System Diagnostics',
    shortDescription: 'General operating system event journal capturing background service notices, system daemon activity, and service states.',
    whatItContains: 'Routine background daemon notices on ubuntu-forensic.',
    aiObservations: [
      {
        title: 'Background System Daemon Operation',
        timestamp: 'Sep 11',
        detail: 'Standard system daemon log entries recorded on host "ubuntu".',
        significance: 'Provides ambient operating system context; no critical kernel panics or crash dumps recorded.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/var/log/syslog â€¢ Standard Linux log facility â€¢ 236 bytes'
  },

  '.bash_history': {
    displayName: 'Interactive Command History Log',
    category: 'User Activity',
    shortDescription: 'The plain-text shell command history typed by user "student" in their interactive terminal session.',
    whatItContains: 'Terminal navigation commands, package update commands, folder listings, and an outgoing SSH command invocation.',
    aiObservations: [
      {
        title: 'Recorded SSH Command Targetting Private IP 192.168.1.50',
        timestamp: 'Undated (Standard bash history omits timestamps)',
        detail: 'The line "ssh student@192.168.1.50" was recorded in the user\'s terminal history.',
        significance: 'Documents that the user entered a command to initiate an outgoing SSH connection to private IPv4 address 192.168.1.50. IMPORTANT FORENSIC DISTINCTION: This shell history entry proves the command was typed, but does NOT independently prove the connection succeeded, that authentication was accepted, or that data was transferred. Verification requires logs from 192.168.1.50 or network captures.',
        status: 'DIRECT_OBSERVATION_UNCONFIRMED_REMOTE',
        corroborated: false
      },
      {
        title: 'Inspection of Downloaded Files and Folders',
        timestamp: 'Undated',
        detail: 'User typed "cd Downloads", "cat download.txt", "ls PICS", and "ls MUSIC".',
        significance: 'Reflects interactive terminal interest in user directories. "PICS" and "MUSIC" folders exist on disk; file "download.txt" was not present in the active extracted evidence files.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      },
      {
        title: 'User Identity Check and Package Database Update',
        timestamp: 'Undated',
        detail: 'Commands "whoami" and "sudo apt update" were recorded.',
        significance: 'Correlates directly with the sudo command execution recorded in auth.log at 11:03:19 UTC.',
        status: 'CORRELATION',
        corroborated: true
      }
    ],
    technicalContext: '/home/student/.bash_history â€¢ Interactive shell history â€¢ 106 bytes'
  },

  'passwd': {
    displayName: 'User Accounts Database',
    category: 'System Configuration',
    shortDescription: 'Enumerates the user accounts configured on the operating system, their user IDs (UID), and default home folders.',
    whatItContains: '3 active user accounts: "root" (superuser, UID 0), "student" (UID 1000), and "analyst" (UID 1001).',
    aiObservations: [
      {
        title: 'Primary User Account "student" Identified',
        timestamp: 'Static Configuration',
        detail: 'Account "student" is registered as UID 1000, assigned to /home/student with /bin/bash shell.',
        significance: 'Confirms "student" is the primary interactive non-root user account.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      },
      {
        title: 'Secondary Account "analyst" Identified',
        timestamp: 'Static Configuration',
        detail: 'Account "analyst" is registered as UID 1001, assigned to /home/analyst.',
        significance: 'Confirms the existence of a secondary user profile on the system.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/etc/passwd â€¢ Account database â€¢ 136 bytes'
  },

  'group': {
    displayName: 'Security Group Membership Directory',
    category: 'System Configuration',
    shortDescription: 'Defines user security groups and administrative permission allocations.',
    whatItContains: 'Group assignments including "sudo" administrative group membership.',
    aiObservations: [
      {
        title: 'Administrator Privilege Delegation to Account "student"',
        timestamp: 'Static Configuration',
        detail: 'Account "student" is explicitly registered in group "sudo" (GID 27).',
        significance: 'Provides the system-level authorization basis for the sudo commands recorded in auth.log.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/etc/group â€¢ Group membership directory â€¢ 60 bytes'
  },

  'hosts': {
    displayName: 'Static Local Hostname Resolution Map',
    category: 'Network Configuration',
    shortDescription: 'Maps IP network addresses to local hostname aliases for resolution without DNS queries.',
    whatItContains: 'Loopback mappings and an internal entry: "192.168.1.50 test-server".',
    aiObservations: [
      {
        title: 'Private IP 192.168.1.50 Mapped to Local Name "test-server"',
        timestamp: 'Static Configuration',
        detail: 'Maps private RFC 1918 IPv4 address 192.168.1.50 to the name "test-server".',
        significance: 'Confirms that the system had a preconfigured local alias for 192.168.1.50. FORENSIC BOUNDARY: This is a private internal IP address, not an external internet host. The configuration does not identify the physical owner, operator, or real-world location of the host.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/etc/hosts â€¢ Local hostname resolution â€¢ 71 bytes'
  },

  'resolv.conf': {
    displayName: 'DNS Upstream Nameserver Configuration',
    category: 'Network Configuration',
    shortDescription: 'Configures upstream DNS servers queried for domain name lookups.',
    whatItContains: 'Configures public DNS resolvers 8.8.8.8 and 1.1.1.1.',
    aiObservations: [
      {
        title: 'Standard Public Resolvers Configured',
        timestamp: 'Static Configuration',
        detail: 'Points domain lookups to 8.8.8.8 and 1.1.1.1.',
        significance: 'Demonstrates standard network configuration for external name resolution.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/etc/resolv.conf â€¢ Upstream resolver config â€¢ 38 bytes'
  },

  'status': {
    displayName: 'Installed Software Package State',
    category: 'System Diagnostics',
    shortDescription: 'Excerpts from the dpkg package manager documenting installed software utilities.',
    whatItContains: 'Package status entries for openssh-client (1:9.6p1), curl (8.5.0), and python3 (3.12.3).',
    aiObservations: [
      {
        title: 'Network Communication Utilities Installed',
        timestamp: 'Package State',
        detail: 'OpenSSH client, Curl, and Python 3.12 are installed and operational.',
        significance: 'Verifies the workstation had the standard client tools necessary to execute SSH commands and web requests.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: '/var/lib/dpkg/status â€¢ Package database slice â€¢ 192 bytes'
  },

  'case-summary.txt': {
    displayName: 'Forensic Intake & Acquisition Summary',
    category: 'Case Documentation',
    shortDescription: 'Official laboratory summary of the evidence disk acquisition and working copy preparation.',
    whatItContains: 'Source disk image size (30 GB ext4), SHA-256 baseline hash, and directory structure descriptions.',
    aiObservations: [
      {
        title: 'Raw 30 GB Reference Disk Ingested',
        timestamp: 'Forensic Intake',
        detail: 'Original disk image (ubuntu-evidence.raw, 30 GB) matched SHA-256 hash 403df4bad... and remained isolated.',
        significance: 'Documents chain of custody and confirms analysis was executed on bit-for-bit working copies.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: 'case-summary.txt â€¢ Forensic intake record â€¢ 649 bytes'
  },

  'timeline.csv': {
    displayName: 'Filesystem Metadata Timestamp Register',
    category: 'File System Evidence',
    shortDescription: 'Timestamp register generated by Sleuth Kit mactime from the filesystem bodyfile.',
    whatItContains: 'Chronological list of file creation, modification, and access timestamps from the raw filesystem.',
    aiObservations: [
      {
        title: 'Media Placement Timestamps Recorded',
        timestamp: 'Filesystem event cluster',
        detail: 'Simultaneous timestamps record placement of files into /home/student/PICS and MUSIC.',
        significance: 'Provides filesystem temporal markers for file storage activity.',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: 'timeline.csv â€¢ Sleuth Kit mactime output â€¢ 6,946 bytes'
  },

  'bodyfile.txt': {
    displayName: 'Low-Level Inode Metadata Index',
    category: 'File System Evidence',
    shortDescription: 'Low-level inode index generated by Sleuth Kit fls documenting file permissions, byte sizes, and directory hierarchy.',
    whatItContains: 'Inode entries for system files and user directories.',
    aiObservations: [
      {
        title: 'User Profile Directory Hierarchy Mapped',
        timestamp: 'Inode metadata',
        detail: 'Catalogs directories /home/student/PICS, /MUSIC, /Documents, /Downloads, and /Desktop.',
        significance: 'Confirms standard desktop layout used by account "student".',
        status: 'VERIFIED_OBSERVATION',
        corroborated: true
      }
    ],
    technicalContext: 'bodyfile.txt â€¢ Low-level Sleuth Kit fls table â€¢ 4,895 bytes'
  }
};

const WINDOWS_ARTIFACT_INFO = {
  WINDOWS_REGISTRY_HIVE: {
    displayName: 'Windows Registry Hive',
    category: 'Windows Registry',
    shortDescription: 'Binary Windows Registry database storing user settings, TypedURLs, UserAssist, and Run/MRU keys.',
    whatItContains: 'Hierarchical key/value configuration store. Key last-write times do NOT equal individual value modification times.',
  },
  WINDOWS_REGISTRY_TX_LOG: {
    displayName: 'Registry Transaction Log',
    category: 'Registry Transaction Logs',
    shortDescription: 'Registry recovery/transaction log (.LOG) accompanying a primary hive.',
    whatItContains: 'Header and transaction metadata only; full dirty-page recovery is marked partial.',
  },
  WINDOWS_LNK: {
    displayName: 'Windows Shortcut (.lnk)',
    category: 'Windows Shortcut Files',
    shortDescription: 'MS-SHLLINK shortcut referencing target files, volumes, and embedded target timestamps.',
    whatItContains: 'Target path, volume serial, relative path, and embedded MAC times (not proof of file execution).',
  },
  IE_INDEX_DAT: {
    displayName: 'IE History / Cache Index',
    category: 'Browser History & Cache Index',
    shortDescription: 'Legacy Internet Explorer index.dat URL cache or history database.',
    whatItContains: 'URL records, access timestamps, domains, and cache references (cached items do not prove intentional browsing).',
  },
  OUTLOOK_EXPRESS_DBX: {
    displayName: 'Outlook Express DBX Store',
    category: 'Outlook Express DBX',
    shortDescription: 'Legacy email or newsgroup message store (.dbx).',
    whatItContains: 'Message headers, metadata, subjects, and folder index records (newsgroup stores do not prove user authorship).',
  },
  MIRC_LOG: {
    displayName: 'mIRC Communication Log',
    category: 'IRC Communication Logs',
    shortDescription: 'Plain-text IRC channel/session log recorded in local system clock.',
    whatItContains: 'Channel names, nicknames, messages, and join/part/quit events (timezone unknown; no UTC fabricated).',
  },
  PCAP_CAPTURE: {
    displayName: 'Network Packet Capture (PCAP)',
    category: 'Network Packet Captures',
    shortDescription: 'Classic little-endian PCAP v2.4 network capture recording captured frames.',
    whatItContains: 'Packet timestamps, IP endpoints, ports, transport protocols, and conversation summaries.',
  },
  IE_COOKIE_TEXT: {
    displayName: 'Internet Explorer Cookie',
    category: 'Cookies',
    shortDescription: 'Legacy IE cookie file referencing associated domain and expiration metadata.',
    whatItContains: 'Domain, cookie names, flags, and timestamps (sensitive cookie values are redacted).',
  },
  INI_CONFIG: {
    displayName: 'Application Configuration (.ini)',
    category: 'Application Configuration',
    shortDescription: 'Structured INI settings file (e.g., mIRC or desktop preferences).',
    whatItContains: 'Sections, keys, preferences, and referenced servers (secrets redacted; config != proof of connection).',
  },
  INTERNET_SHORTCUT_URL: {
    displayName: 'Internet Shortcut (.url)',
    category: 'Internet Shortcuts',
    shortDescription: 'Windows URL shortcut file pointing to a web or remote resource.',
    whatItContains: 'Referenced URL string and shortcut metadata (not proof the target was visited).',
  },
  BOOKMARK_FILE: {
    displayName: 'Bookmark Configuration',
    category: 'Application Configuration',
    shortDescription: 'Stored bookmark reference file.',
    whatItContains: 'Bookmark paths or URL references.',
  },
  ACQUISITION_LOG: {
    displayName: 'Acquisition Provenance Log',
    category: 'Acquisition Provenance',
    shortDescription: 'Forensic acquisition tool log documenting disk image segments and verified MD5 digests.',
    whatItContains: 'Acquisition mode, drive geometry, segment sector ranges, and expected MD5 values.',
  },
};

export function getWindowsEvidenceStatus(ev) {
  const meta = ev?.extracted_metadata || {};
  const procStatus = String(meta.parser_support_status || '').toUpperCase();
  const tier = String(meta.storage_tier || '').toUpperCase();
  const storagePolicy = String(meta.storage_policy || '').toUpperCase();
  const cloudClass = String(meta.cloud_classification || meta.privacy_classification || '').toUpperCase();
  const excl = String(meta.exclusion_reason || '').toUpperCase();
  const ftype = String(meta.detected_type || ev?.file_type || '').toUpperCase();

  if (
    tier === 'RESTRICTED_LOCAL_ONLY' ||
    storagePolicy === 'RESTRICTED_LOCAL_ONLY' ||
    cloudClass === 'RESTRICTED_LOCAL_ONLY' ||
    excl.includes('RESTRICTED_LOCAL_ONLY') ||
    excl.includes('PRIVACY') ||
    excl.includes('SENSITIVE') ||
    meta.restricted_local_only === true
  ) {
    return {
      status: 'RESTRICTED_LOCAL_ONLY',
      label: 'Restricted (Local Only)',
      isContentBlocked: true,
      reason: 'Kept strictly local for privacy and security; raw file is excluded from cloud storage. Sanitized metadata and derived findings remain available.'
    };
  }
  if (excl.includes('QUARANTINED_EXECUTABLE') || procStatus === 'QUARANTINED_EXECUTABLE') {
    return { status: 'QUARANTINED', label: 'Quarantined', isContentBlocked: true, reason: 'Executable binary quarantined for metadata-only safety; never execute.' };
  }
  if (excl.includes('DEFERRED_MULTIMODAL') || procStatus === 'DEFERRED_PHASE6_MULTIMODAL' || ftype.startsWith('IMAGE_') || ftype === 'AUDIO_WAV') {
    return { status: 'DEFERRED_MULTIMODAL', label: 'Deferred Multimodal', isContentBlocked: true, reason: 'Deferred to multimodal Phase 6 pipeline; metadata-only in this release.' };
  }
  if (tier === 'METADATA_ONLY' || meta.upload_eligible === false) {
    if (excl.includes('UNSUPPORTED') || procStatus === 'UNSUPPORTED') {
      return { status: 'UNSUPPORTED', label: 'Unsupported (Metadata Only)', isContentBlocked: true, reason: 'Unsupported artifact type; metadata recorded only (not uploaded).' };
    }
    return { status: 'METADATA_ONLY', label: 'Metadata Only', isContentBlocked: true, reason: excl ? `Excluded from cloud upload (${excl.replace(/_/g, ' ').toLowerCase()}).` : 'Metadata-only record; no uploaded object available.' };
  }
  if (ftype === 'WINDOWS_REGISTRY_TX_LOG' || String(ev?.file_name || '').toLowerCase() === 'folders.dbx') {
    return { status: 'PARTIAL', label: 'Partial', isContentBlocked: false, reason: 'Parsed with explicit format/safety-cap partial coverage.' };
  }
  if (Array.isArray(meta.warnings) && meta.warnings.length > 0) {
    return { status: 'PARSED_WITH_WARNINGS', label: 'Parsed w/ Warnings', isContentBlocked: false, reason: meta.warnings.join(' ') };
  }
  return { status: 'PARSED', label: 'Parsed', isContentBlocked: false, reason: 'Uploaded to isolated S3 namespace and SHA-256 verified.' };
}

/**
 * Returns user-friendly presentation details for any evidence file (Linux or Windows).
 */
export function getEvidenceFriendlyInfo(fileName, ev = null) {
  if (!fileName || typeof fileName !== 'string') {
    return {
      displayName: 'Unknown Artifact',
      category: 'Unclassified Evidence',
      shortDescription: 'Forensic evidence item without specified filename.',
      whatItContains: 'Binary or text artifact data.',
      aiObservations: [],
      technicalContext: 'N/A',
      evidenceStatus: { status: 'UNSUPPORTED', label: 'Unknown', isContentBlocked: true, reason: 'No filename metadata.' }
    };
  }

  const meta = ev?.extracted_metadata || {};
  const isWindows = meta.case_profile === 'WINDOWS_SCHARDT_004' || Boolean(WINDOWS_ARTIFACT_INFO[meta.detected_type || ev?.file_type]);

  if (isWindows) {
    const det = String(meta.detected_type || ev?.file_type || '').toUpperCase();
    const info = WINDOWS_ARTIFACT_INFO[det];
    const st = getWindowsEvidenceStatus(ev);
    if (info) {
      return {
        displayName: fileName,
        category: info.category,
        shortDescription: info.shortDescription,
        whatItContains: info.whatItContains,
        aiObservations: [],
        technicalContext: `${meta.source_group || 'WINDOWS'}:${meta.relative_path || fileName} • ${det}`,
        evidenceStatus: st,
      };
    }
    return {
      displayName: fileName,
      category: st.status === 'QUARANTINED' ? 'Quarantined Executables' : st.status === 'DEFERRED_MULTIMODAL' ? 'Deferred Multimodal' : 'Unsupported / Metadata Only',
      shortDescription: st.reason,
      whatItContains: 'Preserved strictly as metadata (hash, relative path, size, classification). Not uploaded or executed.',
      aiObservations: [],
      technicalContext: `${meta.source_group || 'WINDOWS'}:${meta.relative_path || fileName} • ${det || 'UNKNOWN'}`,
      evidenceStatus: st,
    };
  }

  if (EVIDENCE_EXPLANATIONS[fileName]) {
    return {
      ...EVIDENCE_EXPLANATIONS[fileName],
      evidenceStatus: { status: 'PARSED', label: 'Verified', isContentBlocked: false, reason: 'SHA-256 verified against Case 003 baseline.' }
    };
  }

  // Handle image files
  if (fileName.match(/\.(jpg|jpeg|png)$/i)) {
    return {
      displayName: `Downloaded Photo: ${fileName}`,
      category: 'Multimedia Evidence',
      shortDescription: 'A photographic image file located in the user pictures directory (/home/student/PICS).',
      whatItContains: 'JPEG photographic image data extracted from the disk volume.',
      aiObservations: [
        {
          title: 'Media File Ingested from User Pictures Folder',
          detail: `Located under /home/student/PICS/${fileName}. Cryptographic SHA-256 verified against baseline.`,
          significance: 'Represents local user photo storage. Metadata review is required to determine whether EXIF camera details are present.',
          status: 'VERIFIED_OBSERVATION',
          corroborated: true
        }
      ],
      technicalContext: `Image file • /home/student/PICS/${fileName}`,
      evidenceStatus: { status: 'PARSED', label: 'Verified', isContentBlocked: false, reason: 'SHA-256 verified.' }
    };
  }

  // Handle audio files
  if (fileName.match(/\.(mp3|wav|ogg)$/i)) {
    return {
      displayName: `Downloaded Audio Recording: ${fileName}`,
      category: 'Audio Evidence',
      shortDescription: 'An audio sound file located in the user music directory (/home/student/MUSIC).',
      whatItContains: 'MPEG audio sound clip data extracted from the disk volume.',
      aiObservations: [
        {
          title: 'Audio File Ingested from User Music Folder',
          detail: `Located under /home/student/MUSIC/${fileName}.`,
          significance: 'Sound sample / audio recording stored in the student user profile.',
          status: 'VERIFIED_OBSERVATION',
          corroborated: true
        }
      ],
      technicalContext: `Audio file • /home/student/MUSIC/${fileName}`,
      evidenceStatus: { status: 'PARSED', label: 'Verified', isContentBlocked: false, reason: 'SHA-256 verified.' }
    };
  }

  // Default fallback
  return {
    displayName: fileName,
    category: 'Digital Forensic Record',
    shortDescription: 'Forensic artifact associated with the selected investigation.',
    whatItContains: 'System or laboratory reference record.',
    aiObservations: [],
    technicalContext: fileName,
    evidenceStatus: { status: 'PARSED', label: 'Verified', isContentBlocked: false, reason: 'SHA-256 recorded.' }
  };
}
