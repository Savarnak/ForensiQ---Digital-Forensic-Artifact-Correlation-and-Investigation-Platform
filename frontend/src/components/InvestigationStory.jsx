import React from 'react';
import {
  FileText,
  Shield,
  Search,
  CheckCircle2,
  AlertTriangle,
  Lightbulb,
  ArrowRight,
  Database,
  ExternalLink,
  HelpCircle,
  Clock,
  User,
  Terminal,
  Server
} from 'lucide-react';

export default function InvestigationStory({ activeCase, onNavigateTab }) {
  return (
    <div className="space-y-6 max-w-5xl mx-auto py-2">
      {/* 1. Story Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-lg relative overflow-hidden">
        <div className="space-y-2">
          <div className="flex items-center space-x-2">
            <span className="px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
              CASE CHRONICLE & EVIDENCE NARRATIVE
            </span>
            <span className="text-xs font-mono text-slate-400">
              Case {activeCase?.case_number || 'CASE-003'}
            </span>
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">
            The Investigation Story: What the Evidence Genuinely Demonstrates
          </h1>
          <p className="text-sm text-slate-300 font-sans leading-relaxed max-w-3xl">
            A comprehensive, plain-English synthesis of the digital forensic artifacts collected from the Ubuntu Linux reference workstation. This account rigorously separates direct evidence observations from working hypotheses, accurately classifies network addresses, and maintains evidentiary integrity.
          </p>
        </div>
      </div>

      {/* 2. Chapter 1: What We Examined */}
      <div className="bg-slate-900/95 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800 text-cyan-400">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 1: What We Examined
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Physical evidence intake, custody boundaries, and extraction baseline.
            </p>
          </div>
        </div>

        <div className="text-xs text-slate-300 font-sans space-y-2 leading-relaxed">
          <p>
            The physical evidence intake comprised a <strong>30 GB raw digital disk image</strong> (<code className="text-cyan-400">ubuntu-evidence.raw</code>) formatted with the Linux ext4 filesystem. The cryptographic SHA-256 digest of this image was verified upon intake (<code className="text-cyan-400">403df4bad7a6fad68df9d1591830bab368211b99151d40ceeff122b299047ca0</code>).
          </p>
          <p>
            To uphold chain of custody, the master raw image was preserved untouched. Examiners extracted <strong>36 working artifacts</strong> into isolated workspace copies with read-only filesystem flags. These artifacts comprise:
          </p>
          <ul className="list-disc list-inside space-y-0.5 text-slate-400">
            <li>Authentication log (<code className="text-cyan-400">auth.log</code>, 264 bytes) recording OpenSSH and sudo events.</li>
            <li>System event log (<code className="text-cyan-400">syslog</code>, 236 bytes) recording ambient background daemon activity.</li>
            <li>Terminal command history (<code className="text-cyan-400">.bash_history</code>, 106 bytes) recording typed commands for user <code className="text-cyan-400">student</code>.</li>
            <li>System user database (<code className="text-cyan-400">passwd</code>) and group directory (<code className="text-cyan-400">group</code>).</li>
            <li>Network configuration artifacts (<code className="text-cyan-400">hosts</code> and <code className="text-cyan-400">resolv.conf</code>).</li>
            <li>Filesystem metadata indices (<code className="text-cyan-400">bodyfile.txt</code>, 4,895 bytes and <code className="text-cyan-400">timeline.csv</code>, 6,946 bytes).</li>
            <li>User profile media files: 10 JPEG images stored in <code className="text-cyan-400">/home/student/PICS</code> and 11 audio clips in <code className="text-cyan-400">/home/student/MUSIC</code>.</li>
          </ul>
        </div>
      </div>

      {/* 3. Chapter 2: What We Observed (Confirmed Facts) */}
      <div className="bg-slate-900/95 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-emerald-950 p-2 rounded-lg border border-emerald-800 text-emerald-400">
            <CheckCircle2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 2: What We Observed (Confirmed Facts)
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Directly observed, verifiable forensic facts supported by extracted records.
            </p>
          </div>
        </div>

        <div className="space-y-3 text-xs font-sans">
          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
            <h4 className="font-bold text-emerald-400 font-mono text-[11px] uppercase">
              1. Successful Inbound Password Authentication for User "student"
            </h4>
            <p className="text-slate-300 leading-relaxed">
              On September 11 at 09:12:01 UTC, the system authentication log (<code className="text-cyan-400">auth.log</code>) recorded an accepted password login for account <code className="text-cyan-400">student</code> via an OpenSSH daemon session (process ID: 1200). This confirms valid authentication into that account. <em>Note:</em> The truncated log slice does not record the remote client IP address from which the connection originated.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
            <h4 className="font-bold text-emerald-400 font-mono text-[11px] uppercase">
              2. Confirmed Administrative Privilege Invocations (sudo)
            </h4>
            <p className="text-slate-300 leading-relaxed">
              At 09:14:32 and 11:03:19 UTC, user <code className="text-cyan-400">student</code> successfully executed administrative commands (<code className="text-cyan-400">/usr/bin/ls</code> and <code className="text-cyan-400">/usr/bin/apt update</code>) via <code className="text-cyan-400">sudo</code>. Group configuration records in <code className="text-cyan-400">/etc/group</code> confirm account <code className="text-cyan-400">student</code> was an authorized member of group 27 (sudo).
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
            <h4 className="font-bold text-emerald-400 font-mono text-[11px] uppercase">
              3. Local Network Static Alias Configured for Private IP 192.168.1.50
            </h4>
            <p className="text-slate-300 leading-relaxed">
              The configuration file <code className="text-cyan-400">/etc/hosts</code> contains a static mapping associating RFC 1918 private IPv4 address <code className="text-cyan-400">192.168.1.50</code> with the local name <code className="text-cyan-400">test-server</code>. This is an internal network address; the configuration does not provide evidence regarding the physical owner or external location of that host.
            </p>
          </div>
        </div>
      </div>

      {/* 4. Chapter 3: What Appears Unusual */}
      <div className="bg-slate-900/95 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-amber-950 p-2 rounded-lg border border-amber-800 text-amber-400">
            <AlertTriangle className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 3: What Appears Unusual (Anomalies Requiring Scrutiny)
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Deviations from routine system behavior identified in logs.
            </p>
          </div>
        </div>

        <div className="space-y-3 text-xs font-sans">
          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
            <h4 className="font-bold text-amber-400 font-mono text-[11px] uppercase">
              Failed Authentication Attempt for Unknown User "test"
            </h4>
            <p className="text-slate-300 leading-relaxed">
              At 10:21:44 UTC, between the authorized sessions of user student, OpenSSH process ID 1244 recorded: <code className="text-cyan-400">Failed password for unknown user test</code>.
            </p>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              <em>Investigative Note:</em> Account <code className="text-cyan-400">test</code> does not exist on the machine (<code className="text-cyan-400">/etc/passwd</code>). This could represent an external probe, an automated scan, or a mistyped account name by an authorized user. In the absence of network capture files, its source network address cannot be definitively established.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
            <h4 className="font-bold text-amber-400 font-mono text-[11px] uppercase">
              Command Reference to Unindexed File "download.txt"
            </h4>
            <p className="text-slate-300 leading-relaxed">
              Shell history records that user student entered <code className="text-cyan-400">cd Downloads</code> followed by <code className="text-cyan-400">cat download.txt</code>. However, no file named <code className="text-cyan-400">download.txt</code> was present among the 36 extracted active files. It may have been deleted or overwritten prior to disk acquisition.
            </p>
          </div>
        </div>
      </div>

      {/* 5. Chapter 4: What Connections Were Identified & Crucial Distinctions */}
      <div className="bg-slate-900/95 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800 text-cyan-400">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 4: What Connections Were Identified & Crucial Distinctions
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Separating recorded commands from corroborated network transmissions.
            </p>
          </div>
        </div>

        <div className="text-xs text-slate-300 font-sans space-y-2 leading-relaxed">
          <p>
            The ForensiQ correlation engine linked multiple evidence sources to reconstruct user activity. However, strict forensic boundaries must be maintained:
          </p>
          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-2">
            <div className="flex items-center space-x-2 text-cyan-300 font-mono text-xs">
              <span>[auth.log] Accepted Login</span>
              <ArrowRight className="w-3.5 h-3.5" />
              <span>[.bash_history] Typed Command</span>
              <ArrowRight className="w-3.5 h-3.5" />
              <span>[/etc/hosts] Private IP Alias</span>
            </div>
            <div className="space-y-1.5 text-slate-400 text-[11px] pt-1">
              <p>
                <strong className="text-slate-200">What is confirmed:</strong> The line <code className="text-cyan-400">ssh student@192.168.1.50</code> was typed into the interactive shell, and <code className="text-cyan-400">192.168.1.50</code> is mapped to <code className="text-cyan-400">test-server</code> in <code className="text-cyan-400">/etc/hosts</code>.
              </p>
              <p>
                <strong className="text-amber-400">What is NOT confirmed:</strong> The presence of this command in shell history does <em>not</em> confirm that the network transmission succeeded, that authentication was accepted by the remote host, or that an active session was established. Independent corroboration requires authentication journals from 192.168.1.50 or packet capture data.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* 6. Chapter 5: What Remains Uncertain */}
      <div className="bg-slate-900/95 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-purple-950 p-2 rounded-lg border border-purple-800 text-purple-400">
            <HelpCircle className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 5: What Remains Uncertain (Evidentiary Gaps)
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Gaps where evidence is incomplete or inconclusive.
            </p>
          </div>
        </div>

        <div className="text-xs text-slate-300 font-sans space-y-2 leading-relaxed">
          <ul className="list-disc list-inside space-y-1 text-slate-400">
            <li>
              <strong>Source IP of Inbound SSH Logins:</strong> While authentication was accepted, the remote client IP was not captured in this syslog/authlog excerpt.
            </li>
            <li>
              <strong>Shell Command Timestamps:</strong> Standard <code className="text-cyan-400">.bash_history</code> on Ubuntu ext4 does not include timestamps by default, preventing second-by-second chronological sequencing of user commands.
            </li>
            <li>
              <strong>Benchmark Scope:</strong> Automated timeline reconstruction was omitted by the planner agent during the recorded benchmark execution (0/83 events extracted).
            </li>
          </ul>
        </div>
      </div>

      {/* 7. Chapter 6: Prioritized Next Investigative Inquiries */}
      <div className="bg-slate-900/95 border border-cyan-800/60 rounded-xl p-5 space-y-4 shadow-md">
        <div className="flex items-center space-x-3 border-b border-slate-800 pb-3">
          <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800 text-cyan-400">
            <Lightbulb className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100 font-sans">
              Chapter 6: Prioritized Next Investigative Inquiries
            </h2>
            <p className="text-xs text-slate-400 font-sans">
              Forensically justified, legally proportionate inquiries for investigators.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-sans">
          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5 flex flex-col justify-between">
            <div className="space-y-1">
              <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">Inquiry 1</span>
              <h4 className="font-bold text-slate-200">Consider Authorized Examination of 192.168.1.50</h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Consider obtaining authorized access to private host 192.168.1.50 ("test-server") to examine authentication logs and corroborate whether the outgoing SSH command resulted in an active connection.
              </p>
            </div>
            <button
              onClick={() => onNavigateTab('leads')}
              className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300 text-left pt-2 flex items-center gap-1"
            >
              <span>View Candidate Lead</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5 flex flex-col justify-between">
            <div className="space-y-1">
              <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">Inquiry 2</span>
              <h4 className="font-bold text-slate-200">Assess Carving for "download.txt"</h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Evaluate whether forensic carving of unallocated blocks in the 30 GB raw image could recover deleted content fragments associated with "download.txt" referenced in shell history.
              </p>
            </div>
            <button
              onClick={() => onNavigateTab('evidence')}
              className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300 text-left pt-2 flex items-center gap-1"
            >
              <span>Explore Inode Index</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5 flex flex-col justify-between">
            <div className="space-y-1">
              <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold block">Inquiry 3</span>
              <h4 className="font-bold text-slate-200">Review Ingested Media Artifacts</h4>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Review EXIF photographic metadata and audio sound headers across the 21 user media files to identify potential device models, software tags, or embedded timestamps.
              </p>
            </div>
            <button
              onClick={() => onNavigateTab('evidence')}
              className="text-[10px] font-mono text-cyan-400 hover:text-cyan-300 text-left pt-2 flex items-center gap-1"
            >
              <span>Inspect Photo Files</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
