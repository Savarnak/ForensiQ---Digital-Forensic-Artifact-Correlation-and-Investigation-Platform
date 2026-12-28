import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  User,
  Cpu,
  Lock,
  RefreshCw
} from 'lucide-react';
import { verifyCaseAuditChain, fetchAuditEvents } from '../services/api';

const LEGACY_ACTOR_LABELS = {
  ARGUS_LANGGRAPH_ORCHESTRATOR: 'FORENSIQ_LANGGRAPH_ORCHESTRATOR',
  ARGUS_LANGGRAPH_BRAIN: 'FORENSIQ_LANGGRAPH_ORCHESTRATOR',
  ARGUS_SYSTEM: 'FORENSIQ_SYSTEM',
  ARGUS_PLANNER_BRAIN: 'FORENSIQ_PLANNER_BRAIN',
  ARGUS_EXECUTOR: 'FORENSIQ_EXECUTOR',
  ARGUS: 'FORENSIQ',
};

const AUDIT_ACTION_TITLES = {
  CASE_INGESTED_WINDOWS_004: {
    title: 'Windows Case 004 Dataset Ingested',
    description: 'Authoritative Windows SCHARDT evidence metadata, cloud-verified artifacts, entities, relationships, timeline events, anomalies, and candidate leads were recorded in PostgreSQL.',
  },
  LEAD_NEEDS_MORE_ANALYSIS: {
    title: 'Additional Analysis Requested for Lead',
    description: 'A human reviewer flagged a candidate investigative lead as needing further examination before sign-off.',
  },
  LEAD_APPROVED: {
    title: 'Investigative Lead Approved',
    description: 'An authorized reviewer approved a candidate investigative lead for follow-up.',
  },
  LEAD_REJECTED: {
    title: 'Investigative Lead Rejected',
    description: 'An authorized reviewer rejected a candidate investigative lead as unsupported or non-relevant.',
  },
  ANOMALY_HUMAN_REVIEW: {
    title: 'Anomaly Reviewed by Analyst',
    description: 'An authorized analyst recorded a human review status update on a detected anomaly.',
  },
  ANOMALIES_DETECTED: {
    title: 'Anomalies Detected',
    description: 'Automated anomaly detection rules evaluated case evidence and recorded deviations for review.',
  },
  LEADS_SYNTHESIZED: {
    title: 'Candidate Leads Synthesized',
    description: 'ForensiQ formulated evidence-backed candidate leads subject to human investigator review.',
  },
  INVESTIGATION_COMPLETED: {
    title: 'Investigation Run Completed',
    description: 'The orchestrated investigation workflow finished processing this case.',
  },
  HUMAN_REVIEW_FLAGGED: {
    title: 'Flagged for Human Review',
    description: 'Investigation outputs were marked as requiring human review before any operational conclusions.',
  },
  HUMAN_REVIEW_PREPARED: {
    title: 'Human Review Package Prepared',
    description: 'Candidate findings and supporting references were prepared for the human review board.',
  },
};

function resolveAuditDisplayActor(evt) {
  if (evt?.display_actor) return evt.display_actor;
  const raw = evt?.actor || 'UNKNOWN';
  if (LEGACY_ACTOR_LABELS[raw]) return LEGACY_ACTOR_LABELS[raw];
  if (raw.startsWith('ARGUS_')) return `FORENSIQ_${raw.slice('ARGUS_'.length)}`;
  return raw;
}

function safeParseDetails(rawDetails) {
  if (rawDetails === null || rawDetails === undefined) {
    return { parsed: null, isJsonObject: false, rawText: '' };
  }
  if (typeof rawDetails === 'object') {
    return { parsed: rawDetails, isJsonObject: true, rawText: JSON.stringify(rawDetails, null, 2) };
  }
  const str = String(rawDetails);
  const trimmed = str.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object') {
        return { parsed: obj, isJsonObject: true, rawText: JSON.stringify(obj, null, 2) };
      }
    } catch {
      // Plain text fallback when string is not valid JSON
    }
  }
  return { parsed: null, isJsonObject: false, rawText: str };
}

function formatMetricLabel(key) {
  return String(key || '')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function getActionMeta(eventType) {
  const key = String(eventType || '').toUpperCase();
  if (AUDIT_ACTION_TITLES[key]) return AUDIT_ACTION_TITLES[key];
  return {
    title: formatMetricLabel(key.toLowerCase()) || 'Audit Event',
    description: 'Recorded case activity preserved in the tamper-evident SHA-256 hash chain.',
  };
}

export default function AuditTrailView({ activeCase, auditEvents: propEvents, orchestratorResults, isTechnicalView = false }) {
  const [verificationResult, setVerificationResult] = useState(null);
  const [isVerifying, setIsVerifying] = useState(false);
  const [events, setEvents] = useState([]);

  useEffect(() => {
    const list = (propEvents && Array.isArray(propEvents) && propEvents.length > 0)
      ? propEvents
      : (orchestratorResults?.audit_events || []);
    setEvents(list);
  }, [propEvents, orchestratorResults]);

  useEffect(() => {
    setVerificationResult(null);
    if (activeCase?.id) {
      handleVerifyChain();
    }
  }, [activeCase?.id]);

  const handleVerifyChain = async () => {
    if (!activeCase?.id) return;
    setIsVerifying(true);
    try {
      const res = await verifyCaseAuditChain(activeCase.id);
      setVerificationResult(res);
      const updatedEvents = await fetchAuditEvents(activeCase.id);
      if (Array.isArray(updatedEvents) && updatedEvents.length > 0) {
        setEvents(updatedEvents);
      }
    } catch (err) {
      console.error('Audit verification error:', err);
      setVerificationResult({
        status: 'error',
        verified: false,
        error: err.message
      });
    } finally {
      setIsVerifying(false);
    }
  };

  const chainStatus = verificationResult?.chain_status;
  const isPureValid = chainStatus === 'VALID' || chainStatus === 'EMPTY' || (verificationResult?.verified === true && !chainStatus);
  const isPartialLegacy = chainStatus === 'PARTIALLY_VERIFIED_LEGACY';
  const isLegacyOnly = chainStatus === 'LEGACY_UNCHAINED';
  const isChainTampered = !isPureValid && !isPartialLegacy && !isLegacyOnly && verificationResult?.verified === false;

  const bannerStyle = isPureValid
    ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-300'
    : isPartialLegacy || isLegacyOnly
    ? 'bg-amber-950/35 border-amber-700/70 text-amber-200'
    : 'bg-rose-950/50 border-rose-800 text-rose-300';

  const bannerTitle = isPureValid
    ? 'AUDIT TRAIL HASH CHAIN VERIFIED'
    : isPartialLegacy
    ? 'HASH CHAIN VERIFIED (LEGACY UNCHAINED RECORDS PRESENT)'
    : isLegacyOnly
    ? 'LEGACY AUDIT RECORDS PRESERVED (PRE-HASH SCHEMA)'
    : 'AUDIT TRAIL INTEGRITY FAILURE / TAMPER DETECTED';

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 sm:p-6 shadow-md space-y-6 font-mono text-xs w-full max-w-full min-w-0 overflow-hidden">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4 min-w-0">
        <div className="min-w-0">
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2 break-words">
            <Lock className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Tamper-Evident SHA-256 Audit Trail ({events.length} Records)</span>
          </h2>
          <p className="text-xs text-slate-400 font-sans mt-1 leading-relaxed">
            Every recorded action, ingestion step, and review decision is linked in a tamper-evident SHA-256 hash chain so unauthorized post-hoc modifications can be detected. (Hash chaining is tamper-evident, not hardware WORM immutability.)
          </p>
        </div>

        <button
          onClick={handleVerifyChain}
          disabled={isVerifying || !activeCase?.id}
          className="flex items-center space-x-1.5 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-800 px-3.5 py-1.5 rounded-lg transition shrink-0 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin text-cyan-400' : 'text-slate-400'}`} />
          <span>{isVerifying ? 'Verifying Chain...' : 'Verify Hash Chain'}</span>
        </button>
      </div>

      {/* Verification Status Banner */}
      {verificationResult && (
        <div className={`p-4 rounded-xl border flex flex-col md:flex-row items-start md:items-center justify-between gap-3 min-w-0 overflow-hidden ${bannerStyle}`}>
          <div className="flex items-start space-x-3 min-w-0">
            {isPureValid ? (
              <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
            ) : isPartialLegacy || isLegacyOnly ? (
              <ShieldCheck className="w-6 h-6 text-amber-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div className="space-y-1 min-w-0">
              <h4 className="font-bold text-sm break-words">{bannerTitle}</h4>
              <p className="text-[11px] font-sans opacity-90 break-words">
                {verificationResult.message ||
                  (isPureValid
                    ? `Verified ${verificationResult.verified_count ?? events.length} audit records in sequence without hash breaks.`
                    : `Hash mismatch or broken sequence detected: ${verificationResult.error || 'Chain integrity compromised.'}`)}
              </p>
              {Array.isArray(verificationResult.limitations) && verificationResult.limitations.length > 0 && (
                <p className="text-[10px] font-sans opacity-80 break-words">
                  Note: {verificationResult.limitations[0]}
                </p>
              )}
              {isChainTampered && verificationResult.chained_records !== undefined && (
                <p className="text-[10px] font-mono opacity-90 break-words">
                  Sequence errors: {verificationResult.sequence_errors ?? 0} • Linkage errors: {verificationResult.linkage_errors ?? 0} • Hash mismatches: {verificationResult.hash_mismatches ?? 0}
                </p>
              )}
            </div>
          </div>

          <div className="text-left md:text-right text-[11px] shrink-0 font-mono space-y-0.5">
            <div>
              Chained Verified:{' '}
              <strong className="text-white">
                {verificationResult.valid_chained_records ?? verificationResult.verified_count ?? 0}
                {verificationResult.chained_records !== undefined ? ` / ${verificationResult.chained_records}` : ''}
              </strong>
            </div>
            {(verificationResult.legacy_unchained_records ?? 0) > 0 && (
              <div className="text-[10px] opacity-85">
                Legacy Unchained: <strong className="text-white">{verificationResult.legacy_unchained_records}</strong>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Audit Event Timeline Cards */}
      {events.length === 0 ? (
        <div className="text-center py-12 bg-slate-950/40 border border-dashed border-slate-800 rounded-xl text-slate-500 text-xs">
          No audit events recorded yet for this case. Ingest evidence, plan tasks, or review candidate leads to record audit records.
        </div>
      ) : (
        <div className="space-y-3 min-w-0">
          {events.map((evt, idx) => {
            const hasHash = evt.current_hash && evt.previous_hash;
            const seq = evt.sequence_number !== undefined ? evt.sequence_number : idx + 1;
            const actionMeta = getActionMeta(evt.event_type);
            const { parsed, isJsonObject, rawText } = safeParseDetails(evt.details);
            const summaryText = parsed?.summary || parsed?.reason || parsed?.goal || null;
            const detailEntries = isJsonObject && !Array.isArray(parsed)
              ? Object.entries(parsed).filter(([k, v]) => v !== null && v !== undefined && !['summary', 'reason', 'goal'].includes(k))
              : [];

            return (
              <div
                key={evt.id || idx}
                className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-3 hover:border-slate-700 transition min-w-0 max-w-full overflow-hidden"
              >
                <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2 border-b border-slate-900 pb-2.5 min-w-0">
                  <div className="flex items-start sm:items-center space-x-3 min-w-0">
                    <div className="p-2 rounded bg-slate-900 border border-slate-800 shrink-0">
                      {evt.actor?.includes('OFFICER') || evt.actor?.includes('HUMAN') || evt.event_type?.startsWith('LEAD_') ? (
                        <User className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <Cpu className="w-4 h-4 text-cyan-400" />
                      )}
                    </div>

                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-bold text-slate-100 font-sans text-xs break-words">
                          {actionMeta.title}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-cyan-300 break-all">
                          {evt.event_type}
                        </span>
                        {(evt.is_legacy_actor || evt.actor === 'ARGUS' || evt.actor?.startsWith('ARGUS_')) && (
                          <span
                            title="Historical audit record preserved verbatim in the tamper-evident hash chain"
                            className="px-1.5 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-[10px] text-slate-400 font-medium"
                          >
                            Historical
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-400 mt-0.5">
                        <span className="break-all">
                          Actor: <strong className="text-slate-200">{resolveAuditDisplayActor(evt)}</strong>
                        </span>
                        <span className="text-slate-600">•</span>
                        <span className="text-slate-500 break-all">{evt.timestamp}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center space-x-2 shrink-0">
                    <span className="bg-slate-900 border border-slate-800 px-2.5 py-1 rounded text-[10px] text-slate-400 font-bold">
                      Seq #{seq}
                    </span>
                  </div>
                </div>

                {/* Simplified View: Readable activity summary with expandable structured details */}
                {!isTechnicalView ? (
                  <div className="space-y-2 min-w-0">
                    <p className="text-[11px] text-slate-300 font-sans leading-relaxed break-words">
                      {summaryText || actionMeta.description}
                    </p>

                    {(detailEntries.length > 0 || (!isJsonObject && rawText)) && (
                      <details className="bg-slate-900/50 border border-slate-800 rounded-lg overflow-hidden group">
                        <summary className="px-3 py-1.5 cursor-pointer list-none flex items-center justify-between text-[10px] font-sans font-medium text-slate-400 hover:text-slate-200">
                          <span>Show record details ({detailEntries.length || 1})</span>
                          <span className="text-slate-500 group-open:rotate-180 transition-transform">▾</span>
                        </summary>
                        <div className="px-3 pb-3 pt-2 border-t border-slate-800 space-y-2 min-w-0">
                          {detailEntries.length > 0 && (
                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 min-w-0">
                              {detailEntries.map(([k, v]) => {
                                const displayVal = typeof v === 'object' ? JSON.stringify(v) : String(v);
                                return (
                                  <div
                                    key={k}
                                    className="bg-slate-950 border border-slate-800/90 rounded-lg px-2.5 py-1.5 min-w-0 overflow-hidden"
                                  >
                                    <span className="text-[9px] font-mono uppercase text-slate-500 block truncate">
                                      {formatMetricLabel(k)}
                                    </span>
                                    <span className="text-[11px] font-mono text-slate-200 break-all block">
                                      {displayVal}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                          {!isJsonObject && rawText && (
                            <div className="text-[11px] text-slate-300 font-sans bg-slate-950 border border-slate-800 rounded-lg p-2.5 break-words whitespace-pre-wrap overflow-x-auto">
                              {rawText}
                            </div>
                          )}
                        </div>
                      </details>
                    )}
                  </div>
                ) : (
                  /* Expert View: Contained, scrollable formatted raw JSON / text */
                  <div className="min-w-0 max-w-full">
                    {summaryText && (
                      <p className="text-[11px] text-slate-300 font-sans mb-2 break-words">{summaryText}</p>
                    )}
                    <pre className="text-[10px] font-mono text-slate-300 bg-slate-900 border border-slate-800 rounded-lg p-3 overflow-x-auto max-h-64 whitespace-pre-wrap break-all">
                      {rawText || 'No details recorded.'}
                    </pre>
                  </div>
                )}

                {/* Cryptographic Hash Chaining Metadata */}
                {hasHash && (
                  <div className="pt-2 border-t border-slate-900 grid grid-cols-1 md:grid-cols-2 gap-2 text-[10px] text-slate-500 min-w-0">
                    <div className="min-w-0 break-all">
                      <span className="text-slate-400 font-bold">Prev Hash: </span>
                      <span className="text-slate-500 font-mono" title={evt.previous_hash}>
                        {isTechnicalView ? evt.previous_hash : `${evt.previous_hash.slice(0, 24)}...`}
                      </span>
                    </div>
                    <div className="min-w-0 break-all text-left md:text-right">
                      <span className="text-slate-400 font-bold">Curr Hash: </span>
                      <span className="text-cyan-400 font-mono" title={evt.current_hash}>
                        {isTechnicalView ? evt.current_hash : `${evt.current_hash.slice(0, 24)}...`}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
