import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  User,
  Cpu,
  Clock,
  Lock,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Hash,
  FileText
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

function resolveAuditDisplayActor(evt) {
  if (evt?.display_actor) return evt.display_actor;
  const raw = evt?.actor || 'UNKNOWN';
  if (LEGACY_ACTOR_LABELS[raw]) return LEGACY_ACTOR_LABELS[raw];
  if (raw.startsWith('ARGUS_')) return `FORENSIQ_${raw.slice('ARGUS_'.length)}`;
  return raw;
}

export default function AuditTrailView({ activeCase, auditEvents: propEvents, orchestratorResults }) {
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
      // Reload persisted audit events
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
    ? 'AUDIT TRAIL CRYPTOGRAPHICALLY VERIFIED'
    : isPartialLegacy
    ? 'HASH CHAIN VERIFIED (LEGACY UNCHAINED RECORDS PRESENT)'
    : isLegacyOnly
    ? 'LEGACY AUDIT RECORDS PRESERVED (PRE-HASH SCHEMA)'
    : 'AUDIT TRAIL INTEGRITY FAILURE / TAMPER DETECTED';

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6 font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Lock className="w-5 h-5 text-cyan-400" />
            Cryptographic SHA-256 Tamper-Evident Audit Trail ({events.length} Records)
          </h2>
          <p className="text-xs text-slate-400 font-sans mt-1">
            Every investigator action, evidence ingestion, and agent orchestration step is immutably hash-chained to detect unauthorized alterations.
          </p>
        </div>

        <button
          onClick={handleVerifyChain}
          disabled={isVerifying || !activeCase?.id}
          className="flex items-center space-x-1.5 text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-200 border border-slate-800 px-3.5 py-1.5 rounded-lg transition shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin text-cyan-400' : 'text-slate-400'}`} />
          <span>{isVerifying ? 'Verifying Chain...' : 'Verify Cryptographic Chain'}</span>
        </button>
      </div>

      {/* Verification Status Banner */}
      {verificationResult && (
        <div className={`p-4 rounded-xl border flex flex-col md:flex-row items-start md:items-center justify-between gap-3 ${bannerStyle}`}>
          <div className="flex items-start space-x-3">
            {isPureValid ? (
              <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
            ) : isPartialLegacy || isLegacyOnly ? (
              <ShieldCheck className="w-6 h-6 text-amber-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div className="space-y-1">
              <h4 className="font-bold text-sm">{bannerTitle}</h4>
              <p className="text-[11px] font-sans opacity-90">
                {verificationResult.message ||
                  (isPureValid
                    ? `Verified ${verificationResult.verified_count ?? events.length} audit records in sequence without hash breaks.`
                    : `Hash mismatch or broken sequence detected: ${verificationResult.error || 'Chain integrity compromised.'}`)}
              </p>
              {Array.isArray(verificationResult.limitations) && verificationResult.limitations.length > 0 && (
                <p className="text-[10px] font-sans opacity-80">
                  Note: {verificationResult.limitations[0]}
                </p>
              )}
              {isChainTampered && verificationResult.chained_records !== undefined && (
                <p className="text-[10px] font-mono opacity-90">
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
        <div className="space-y-3">
          {events.map((evt, idx) => {
            const hasHash = evt.current_hash && evt.previous_hash;
            const seq = evt.sequence_number !== undefined ? evt.sequence_number : idx + 1;

            return (
              <div
                key={evt.id || idx}
                className="bg-slate-950 border border-slate-800 p-4 rounded-xl space-y-2.5 hover:border-slate-700 transition"
              >
                <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2 border-b border-slate-900 pb-2">
                  <div className="flex items-center space-x-3">
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      {evt.actor?.includes('OFFICER') || evt.actor?.includes('HUMAN') ? (
                        <User className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <Cpu className="w-4 h-4 text-cyan-400" />
                      )}
                    </div>

                    <div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-bold text-cyan-300">{evt.event_type}</span>
                        <span className="text-slate-600">•</span>
                        <span className="text-slate-400">
                          Actor: <strong className="text-slate-200">{resolveAuditDisplayActor(evt)}</strong>
                        </span>
                        {(evt.is_legacy_actor || evt.actor === 'ARGUS' || evt.actor?.startsWith('ARGUS_')) && (
                          <span
                            title="Historical audit record preserved verbatim in cryptographic hash chain"
                            className="px-1.5 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-[10px] text-slate-400 font-medium"
                          >
                            Historical
                          </span>
                        )}
                      </div>
                      <span className="text-[10px] text-slate-500">{evt.timestamp}</span>
                    </div>
                  </div>

                  <div className="flex items-center space-x-2">
                    <span className="bg-slate-900 border border-slate-800 px-2.5 py-1 rounded text-[10px] text-slate-400 font-bold">
                      Seq #{seq}
                    </span>
                  </div>
                </div>

                {/* Event Details */}
                <div className="text-[11px] text-slate-300 font-sans leading-relaxed">
                  {evt.details?.summary ||
                    evt.details?.reason ||
                    evt.details?.goal ||
                    (typeof evt.details === 'object' ? JSON.stringify(evt.details) : String(evt.details))}
                </div>

                {/* Cryptographic Hash Chaining Metadata */}
                {hasHash && (
                  <div className="pt-2 border-t border-slate-900 grid grid-cols-1 md:grid-cols-2 gap-2 text-[10px] text-slate-500">
                    <div className="truncate">
                      <span className="text-slate-400 font-bold">Prev Hash: </span>
                      <span className="text-slate-500 font-mono">{evt.previous_hash.slice(0, 24)}...</span>
                    </div>
                    <div className="truncate text-left md:text-right">
                      <span className="text-slate-400 font-bold">Curr Hash: </span>
                      <span className="text-cyan-400 font-mono">{evt.current_hash.slice(0, 24)}...</span>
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
