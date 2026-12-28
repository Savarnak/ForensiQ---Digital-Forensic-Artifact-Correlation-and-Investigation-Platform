import React, { useEffect, useMemo, useState } from 'react';
import {
  FileText,
  Layers,
  GitBranch,
  Lightbulb,
  ArrowRight,
  RefreshCw,
  AlertCircle,
  X,
  CheckCircle2,
  HelpCircle,
} from 'lucide-react';
import { fetchCaseFindings } from '../services/api';
import { resolveCanonicalEvidence } from '../utils/canonicalEvidenceResolver';

function extractExplicitIds(lead, key) {
  const top = lead?.[key];
  if (Array.isArray(top) && top.length > 0) return top;
  const nested = lead?.analysis_details?.[key];
  if (Array.isArray(nested) && nested.length > 0) return nested;
  return [];
}

function fmtTs(ts) {
  if (!ts) return 'Undated / unknown time';
  return String(ts).replace('T', ' ').replace(/\.\d+Z$/, ' UTC').replace(/Z$/, ' UTC');
}

function findMatchingEvidence(refId, evidenceList, expectedCaseId = null) {
  const canonical = resolveCanonicalEvidence(refId, evidenceList, expectedCaseId);
  return canonical ? canonical.evidence : null;
}

export default function LeadTraceabilityPanel({
  activeCase,
  lead,
  evidenceList = [],
  onOpenEvidence,
  isTechnicalView = false,
}) {
  const caseId = activeCase?.id || '';
  const leadKey = lead?.analysis_details?.lead_id || lead?.lead_id || lead?.id || '';

  const evidenceIds = useMemo(
    () => extractExplicitIds(lead, 'supporting_evidence_ids'),
    [lead]
  );
  const activityIds = useMemo(
    () => extractExplicitIds(lead, 'supporting_activity_ids'),
    [lead]
  );
  const relationshipIds = useMemo(
    () => extractExplicitIds(lead, 'supporting_relationship_ids'),
    [lead]
  );
  const recordIds = useMemo(
    () => extractExplicitIds(lead, 'supporting_record_ids'),
    [lead]
  );

  const hasExplicitLinks = activityIds.length > 0 || relationshipIds.length > 0;

  const [activities, setActivities] = useState([]);
  const [relationships, setRelationships] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selectedRelId, setSelectedRelId] = useState(null);
  const [selectedApp, setSelectedApp] = useState('ALL');

  useEffect(() => {
    setSelectedRelId(null);
    setSelectedApp('ALL');
    if (!caseId || !hasExplicitLinks) {
      setActivities([]);
      setRelationships([]);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError(null);

    Promise.all([
      fetchCaseFindings(caseId, {
        findingType: 'RECONSTRUCTED_ACTIVITY',
        limit: 200,
        signal: controller.signal,
      }),
      fetchCaseFindings(caseId, {
        findingType: 'ACTIVITY_RELATIONSHIP',
        limit: 200,
        signal: controller.signal,
      }),
    ])
      .then(([aRes, rRes]) => {
        if (cancelled) return;
        setActivities(aRes?.items || []);
        setRelationships(rRes?.items || []);
      })
      .catch((err) => {
        if (!cancelled && err?.name !== 'AbortError') {
          setError(err?.message || 'Failed to resolve lead traceability references.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [caseId, hasExplicitLinks]);

  const actById = useMemo(() => {
    const m = {};
    for (const row of activities) {
      const a = row?.content || {};
      if (a.activity_id) m[a.activity_id] = { ...a, _runId: row.investigation_run_id };
    }
    return m;
  }, [activities]);

  const relById = useMemo(() => {
    const m = {};
    for (const row of relationships) {
      const r = row?.content || {};
      if (r.relationship_id) m[r.relationship_id] = { ...r, _runId: row.investigation_run_id };
    }
    return m;
  }, [relationships]);

  const resolvedActivities = useMemo(
    () => activityIds.map((id) => actById[id]).filter(Boolean),
    [activityIds, actById]
  );
  const unresolvedActivityIds = useMemo(
    () => activityIds.filter((id) => !actById[id]),
    [activityIds, actById]
  );

  const resolvedRelationships = useMemo(
    () => relationshipIds.map((id) => relById[id]).filter(Boolean),
    [relationshipIds, relById]
  );
  const unresolvedRelationshipIds = useMemo(
    () => relationshipIds.filter((id) => !relById[id]),
    [relationshipIds, relById]
  );

  const resolvedEvidence = useMemo(() => {
    return evidenceIds.map((ref) => {
      const match = findMatchingEvidence(ref, evidenceList, caseId);
      return {
        ref,
        match,
        displayName: match?.file_name || ref,
        isRestricted:
          match?.extracted_metadata?.storage_tier === 'RESTRICTED_LOCAL_ONLY' ||
          match?.extracted_metadata?.restricted_local_only === true,
      };
    });
  }, [evidenceIds, evidenceList]);

  const appGroups = useMemo(() => {
    const names = new Set();
    for (const a of resolvedActivities) {
      if (a.application_or_object) names.add(a.application_or_object);
    }
    return ['ALL', ...Array.from(names).sort()];
  }, [resolvedActivities]);

  const filteredRelationships = useMemo(() => {
    if (selectedApp === 'ALL') return resolvedRelationships;
    return resolvedRelationships.filter((rel) => {
      const src = actById[rel.source_activity_id];
      const tgt = actById[rel.target_activity_id];
      return (
        src?.application_or_object === selectedApp ||
        tgt?.application_or_object === selectedApp
      );
    });
  }, [resolvedRelationships, selectedApp, actById]);

  const selectedRel = selectedRelId ? relById[selectedRelId] : null;
  const runProvenanceId =
    resolvedActivities[0]?._runId ||
    resolvedRelationships[0]?._runId ||
    lead?.investigation_run_id ||
    null;

  if (!hasExplicitLinks) {
    return null;
  }

  return (
    <div className="bg-slate-950/90 border border-cyan-900/60 rounded-xl p-3.5 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitBranch className="w-4 h-4 text-cyan-400 shrink-0" />
          <span className="text-[11px] font-bold text-cyan-200 uppercase tracking-wider">
            Explicit Evidence Traceability
          </span>
        </div>
        {runProvenanceId && (
          <span className="text-[10px] font-mono text-slate-400">
            Run: {String(runProvenanceId).slice(0, 8)}… (deterministic)
          </span>
        )}
      </div>

      {/* Visual Workflow Strip: Evidence -> Activities -> Relationships -> Lead */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
        <div className="bg-slate-900 border border-emerald-900/60 rounded-lg p-2 space-y-0.5">
          <div className="text-[9px] font-mono uppercase text-emerald-400 flex items-center gap-1">
            <FileText className="w-3 h-3" /> Evidence
          </div>
          <div className="font-bold text-slate-100">{evidenceIds.length} refs</div>
          <div className="text-[10px] text-slate-400">
            {resolvedEvidence.filter((e) => e.match).length} resolved in Vault
          </div>
        </div>
        <div className="bg-slate-900 border border-sky-900/60 rounded-lg p-2 space-y-0.5">
          <div className="text-[9px] font-mono uppercase text-sky-400 flex items-center gap-1">
            <Layers className="w-3 h-3" /> Activities
          </div>
          <div className="font-bold text-slate-100">{activityIds.length} refs</div>
          <div className="text-[10px] text-slate-400">
            {resolvedActivities.length} resolved
          </div>
        </div>
        <div className="bg-slate-900 border border-amber-900/60 rounded-lg p-2 space-y-0.5">
          <div className="text-[9px] font-mono uppercase text-amber-400 flex items-center gap-1">
            <GitBranch className="w-3 h-3" /> Relationships
          </div>
          <div className="font-bold text-slate-100">{relationshipIds.length} refs</div>
          <div className="text-[10px] text-slate-400">
            {resolvedRelationships.length} resolved
          </div>
        </div>
        <div className="bg-slate-900 border border-indigo-900/60 rounded-lg p-2 space-y-0.5">
          <div className="text-[9px] font-mono uppercase text-indigo-300 flex items-center gap-1">
            <Lightbulb className="w-3 h-3" /> Lead
          </div>
          <div className="font-bold text-slate-100 font-mono text-[10px] truncate">{leadKey}</div>
          <div className="text-[10px] text-slate-400">
            {recordIds.length} record IDs
          </div>
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-2 text-xs text-slate-400 py-2">
          <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" />
          Resolving linked activities and relationships...
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 text-xs text-rose-300 bg-rose-950/30 border border-rose-900/60 rounded-lg p-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Unresolved Reference Notice */}
      {!loading && !error && (unresolvedActivityIds.length > 0 || unresolvedRelationshipIds.length > 0) && (
        <div className="text-[10px] text-amber-300 bg-amber-950/25 border border-amber-800/60 rounded-lg p-2">
          Some referenced IDs could not be resolved in current persisted findings:
          {unresolvedActivityIds.length > 0 && ` ${unresolvedActivityIds.length} activity ref(s)`}
          {unresolvedRelationshipIds.length > 0 && ` ${unresolvedRelationshipIds.length} relationship ref(s)`}.
        </div>
      )}

      {/* Explicit Evidence Chips */}
      {resolvedEvidence.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-[10px] font-mono uppercase text-emerald-400 font-bold">
            Supporting Evidence References ({resolvedEvidence.length})
          </div>
          <div className="flex flex-wrap gap-1.5">
            {resolvedEvidence.map((ev) => (
              <button
                key={ev.ref}
                type="button"
                onClick={() => onOpenEvidence && onOpenEvidence(ev.match?.id || ev.ref)}
                title={
                  ev.match
                    ? `Open ${ev.displayName} in Evidence Vault${ev.isRestricted ? ' (Restricted local-only metadata)' : ''}`
                    : `Reference ${ev.ref} (not matched to loaded Vault row)`
                }
                className={`px-2 py-1 rounded text-[10px] font-mono border break-all text-left transition ${
                  ev.match
                    ? ev.isRestricted
                      ? 'bg-rose-950/30 border-rose-800 text-rose-200 hover:border-rose-500'
                      : 'bg-slate-900 border-slate-700 text-emerald-300 hover:border-cyan-500'
                    : 'bg-slate-900/50 border-slate-800 text-slate-400 hover:border-slate-600'
                }`}
              >
                {ev.displayName}
                {ev.isRestricted ? ' (restricted)' : ''}
                {!ev.match ? ' (ref only)' : ''}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Interactive Mini-Graph of Explicit Relationships */}
      {!loading && resolvedRelationships.length > 0 && (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[10px] font-mono uppercase text-cyan-300 font-bold">
              Lead-Specific Activity Connections ({filteredRelationships.length} / {resolvedRelationships.length})
            </span>
            <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-400">
              <span className="inline-flex items-center gap-1">
                <span className="w-4 border-t-2 border-solid border-emerald-400 inline-block" /> Observed / Exact
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-4 border-t-2 border-dashed border-amber-400 inline-block" /> Inferred filename match
              </span>
            </div>
          </div>

          {appGroups.length > 2 && (
            <div className="flex flex-wrap gap-1.5">
              {appGroups.map((app) => (
                <button
                  key={app}
                  type="button"
                  onClick={() => setSelectedApp(app)}
                  className={`px-2 py-0.5 rounded text-[10px] border transition ${
                    selectedApp === app
                      ? 'bg-cyan-950 border-cyan-500 text-cyan-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {app === 'ALL' ? 'All software sequences' : app}
                </button>
              ))}
            </div>
          )}

          <p className="text-[10px] text-slate-500">
            Only explicitly linked stages are shown below. Not every application has recorded evidence for installation, execution, and cleanup.
          </p>

          <div className="space-y-1.5">
            {filteredRelationships.map((rel) => {
              const src = actById[rel.source_activity_id];
              const tgt = actById[rel.target_activity_id];
              const isInferred = String(rel.relationship_status || rel.classification || '').toUpperCase() === 'INFERRED';
              const isActive = selectedRelId === rel.relationship_id;

              return (
                <button
                  key={rel.relationship_id}
                  type="button"
                  onClick={() => setSelectedRelId(isActive ? null : rel.relationship_id)}
                  className={`w-full text-left p-2.5 rounded-lg border transition ${
                    isActive
                      ? 'bg-cyan-950/30 border-cyan-500'
                      : 'bg-slate-900/80 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-2 text-[11px]">
                    <div className="min-w-0">
                      <div className="font-semibold text-slate-100 truncate">
                        {src?.application_or_object || rel.source_activity_id}
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">
                        {src?.action || src?.activity_category || 'Activity'}
                      </div>
                    </div>

                    <div className="flex flex-col items-center px-1 shrink-0">
                      <div
                        className={`w-12 border-t-2 ${
                          isInferred ? 'border-dashed border-amber-400' : 'border-solid border-emerald-400'
                        }`}
                      />
                      <span
                        className={`text-[9px] font-mono uppercase mt-0.5 flex items-center gap-0.5 ${
                          isInferred ? 'text-amber-300' : 'text-emerald-400'
                        }`}
                      >
                        {isInferred ? <HelpCircle className="w-2.5 h-2.5" /> : <CheckCircle2 className="w-2.5 h-2.5" />}
                        {isInferred ? 'Inferred' : 'Exact'}
                      </span>
                    </div>

                    <div className="min-w-0 text-right">
                      <div className="font-semibold text-slate-100 truncate">
                        {tgt?.application_or_object || rel.target_activity_id}
                      </div>
                      <div className="text-[10px] text-slate-400 truncate">
                        {tgt?.action || tgt?.activity_category || 'Activity'}
                      </div>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {selectedRel && (
            <div className="bg-slate-900 border border-cyan-800/70 rounded-lg p-3 space-y-2 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-cyan-200 flex items-center gap-1.5">
                  <ArrowRight className="w-3.5 h-3.5" />
                  {String(selectedRel.relationship_type || 'LINKED').replace(/_/g, ' ')}
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedRelId(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              {selectedRel.rationale && (
                <p className="text-slate-300 leading-relaxed">{selectedRel.rationale}</p>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px] font-mono text-slate-400">
                <div>
                  <div className="text-slate-500">SOURCE TIME</div>
                  <div>{fmtTs(actById[selectedRel.source_activity_id]?.normalized_timestamp)}</div>
                </div>
                <div>
                  <div className="text-slate-500">TARGET TIME</div>
                  <div>{fmtTs(actById[selectedRel.target_activity_id]?.normalized_timestamp)}</div>
                </div>
              </div>
              {isTechnicalView && (
                <div className="text-[10px] font-mono text-slate-500 break-all">
                  {selectedRel.relationship_id} ({selectedRel.source_activity_id} → {selectedRel.target_activity_id})
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Expert Technical Record IDs */}
      {isTechnicalView && recordIds.length > 0 && (
        <details className="text-[10px] font-mono text-slate-400">
          <summary className="cursor-pointer hover:text-slate-200">
            Supporting Record IDs ({recordIds.length})
          </summary>
          <div className="flex flex-wrap gap-1 mt-1.5">
            {recordIds.map((rid) => (
              <span key={rid} className="px-1.5 py-0.5 bg-slate-900 border border-slate-800 rounded text-cyan-300">
                {rid}
              </span>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}
