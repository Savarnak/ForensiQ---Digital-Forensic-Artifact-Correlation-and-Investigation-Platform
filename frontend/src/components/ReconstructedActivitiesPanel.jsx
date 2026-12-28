import React, { useEffect, useMemo, useState } from 'react';
import { Clock, RefreshCw, AlertCircle, Search, Layers, HelpCircle } from 'lucide-react';
import { fetchCaseFindings } from '../services/api';

const FRIENDLY_CATEGORY = {
  ACCOUNT_OBSERVATION: 'Computer account record',
  SOFTWARE_INSTALL: 'Software installation',
  SOFTWARE_EXECUTION: 'Application execution',
  INSTALLER_CLEANUP: 'Installer moved to Recycle Bin',
  FILE_DELETION: 'File deletion record',
  COMMUNICATION_ACTIVITY: 'Email or newsgroup activity',
  COMMUNICATION_OBSERVATION: 'Email or newsgroup record',
  NETWORK_OBSERVATION: 'Network activity record',
  NETWORK_CONFIG: 'Network configuration',
  SYSTEM_EVENT: 'System event log record',
  REGISTRY_ACTIVITY: 'System setting activity',
  CONFIGURATION_RECORD: 'Application configuration',
};

const FRIENDLY_UNCERTAINTY = {
  KEY_LAST_WRITE_NOT_LOGON_TIME: 'Account record update time, not a confirmed login',
  EXACT_UTC: 'Confirmed UTC timestamp',
  CONFIRMED_UTC: 'Confirmed UTC timestamp',
  INFERRED_LOCAL_TO_UTC: 'Inferred local-to-UTC conversion',
  UNKNOWN_LOCAL_TIMEZONE: 'Unknown local timezone',
  UNKNOWN_TIMEZONE: 'Unknown timezone',
  UNDATED: 'No timestamp recorded',
  UNKNOWN: 'Timestamp certainty unknown',
};

function isConfirmedSortableUtc(a) {
  const norm = a?.normalized_timestamp;
  if (!norm) return false;
  const unc = String(a?.timestamp_uncertainty || '').toUpperCase();
  if (unc.includes('UNKNOWN_TIME') || unc.includes('UNKNOWN_LOCAL') || unc === 'UNDATED') {
    return false;
  }
  const ms = Date.parse(norm);
  return Number.isFinite(ms);
}

function fmtTs(ts) {
  if (!ts) return null;
  return String(ts).replace('T', ' ').replace(/\.\d+Z$/, ' UTC').replace(/Z$/, ' UTC');
}

function getDateKey(ts) {
  if (!ts) return 'Unknown Date';
  const s = String(ts);
  return s.length >= 10 ? s.slice(0, 10) : s;
}

function friendlyLabel(raw, map, isTechnicalView) {
  if (!raw) return 'Unspecified';
  if (isTechnicalView) return raw;
  return map[raw] || raw.replace(/_/g, ' ').toLowerCase().replace(/^./, (c) => c.toUpperCase());
}

function renderActivityRow(row, { isTechnicalView, onOpenEvidence }) {
  const a = row.content || {};
  const sortable = isConfirmedSortableUtc(a);
  const tsDisplay = sortable
    ? fmtTs(a.normalized_timestamp)
    : `Recorded: ${a.original_timestamp || a.normalized_timestamp || 'No timestamp'}`;
  const catLabel = friendlyLabel(a.activity_category, FRIENDLY_CATEGORY, isTechnicalView);
  const uncLabel = friendlyLabel(a.timestamp_uncertainty || 'UNKNOWN', FRIENDLY_UNCERTAINTY, isTechnicalView);

  return (
    <div
      key={row.id}
      className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
    >
      <div className="min-w-0 space-y-0.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-100 break-words">
            {a.application_or_object || 'Unnamed record'}
          </span>
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
            {catLabel}
          </span>
        </div>
        <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-2">
          {sortable ? (
            <Clock className="w-3 h-3 shrink-0 text-emerald-400" />
          ) : (
            <HelpCircle className="w-3 h-3 shrink-0 text-amber-400" />
          )}
          <span>{tsDisplay}</span>
          <span className="text-slate-600">•</span>
          <span className={sortable ? 'text-emerald-300/80' : 'text-amber-300/90'}>
            {uncLabel}
          </span>
        </div>
        {isTechnicalView && a.action && (
          <div className="text-[10px] font-mono text-slate-500">
            {a.action} {a.activity_id ? `• ${a.activity_id}` : ''}
          </div>
        )}
      </div>
      {(a.supporting_evidence_ids || [])[0] && onOpenEvidence && (
        <button
          type="button"
          onClick={() => onOpenEvidence(a.supporting_evidence_ids[0])}
          className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-emerald-300 hover:border-cyan-500 shrink-0"
        >
          Open source
        </button>
      )}
    </div>
  );
}

export default function ReconstructedActivitiesPanel({ activeCase, onOpenEvidence, isTechnicalView = false }) {
  const caseId = activeCase?.id || '';
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [catFilter, setCatFilter] = useState('ALL');
  const [timeMode, setTimeMode] = useState('ALL'); // ALL | DATED | UNDATED
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  useEffect(() => {
    setPage(1);
    setCatFilter('ALL');
    setTimeMode('ALL');
    setSearch('');
    if (!caseId) {
      setItems([]);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchCaseFindings(caseId, { findingType: 'RECONSTRUCTED_ACTIVITY', limit: 200, signal: controller.signal })
      .then((res) => { if (!cancelled) setItems(res?.items || []); })
      .catch((err) => { if (!cancelled && err?.name !== 'AbortError') setError(err?.message || 'Failed to load activities.'); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; controller.abort(); };
  }, [caseId]);

  const categories = useMemo(() => {
    const s = new Set(items.map((r) => r.content?.activity_category).filter(Boolean));
    return ['ALL', ...Array.from(s).sort()];
  }, [items]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((row) => {
      const a = row.content || {};
      if (catFilter !== 'ALL' && a.activity_category !== catFilter) return false;
      const isDated = isConfirmedSortableUtc(a);
      if (timeMode === 'DATED' && !isDated) return false;
      if (timeMode === 'UNDATED' && isDated) return false;
      if (q) {
        const hay = `${a.application_or_object || ''} ${a.action || ''} ${(a.source_references || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [items, catFilter, timeMode, search]);

  const { sortedDated, undatedList } = useMemo(() => {
    const dated = [];
    const undated = [];
    for (const row of filtered) {
      if (isConfirmedSortableUtc(row.content)) {
        dated.push(row);
      } else {
        undated.push(row);
      }
    }
    dated.sort((a, b) => Date.parse(a.content.normalized_timestamp) - Date.parse(b.content.normalized_timestamp));
    return { sortedDated: dated, undatedList: undated };
  }, [filtered]);

  const totalPages = Math.max(1, Math.ceil(sortedDated.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedDated = sortedDated.slice((safePage - 1) * pageSize, safePage * pageSize);

  const groupedDated = useMemo(() => {
    const groups = [];
    let currentKey = null;
    for (const row of pagedDated) {
      const key = getDateKey(row.content?.normalized_timestamp);
      if (key !== currentKey) {
        groups.push({ dateKey: key, rows: [row] });
        currentKey = key;
      } else {
        groups[groups.length - 1].rows.push(row);
      }
    }
    return groups;
  }, [pagedDated]);

  if (loading) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex items-center gap-2 text-xs text-slate-400">
        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" /> Loading reconstructed activities...
      </div>
    );
  }
  if (error) {
    return (
      <div className="bg-slate-900 border border-rose-900/60 rounded-xl p-4 flex items-center gap-2 text-xs text-rose-300">
        <AlertCircle className="w-4 h-4 shrink-0" /> {error}
      </div>
    );
  }
  if (items.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-center text-xs text-slate-400">
        No supplemental reconstructed activities are stored for this case.
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Layers className="w-4 h-4 text-cyan-400" />
          <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wider">
            Reconstructed Activities ({filtered.length} / {items.length})
          </h3>
        </div>
        <span className="text-[10px] text-slate-400">
          {sortedDated.length} chronologically ordered • {undatedList.length} undated / unknown timezone
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
            placeholder="Filter by app, action, or source..."
            className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>
        <select
          value={catFilter}
          onChange={(e) => { setCatFilter(e.target.value); setPage(1); }}
          className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
        >
          {categories.map((c) => (
            <option key={c} value={c}>
              {c === 'ALL' ? 'All Categories' : friendlyLabel(c, FRIENDLY_CATEGORY, isTechnicalView)}
            </option>
          ))}
        </select>
        <select
          value={timeMode}
          onChange={(e) => { setTimeMode(e.target.value); setPage(1); }}
          className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="ALL">All timestamps</option>
          <option value="DATED">Chronological UTC only</option>
          <option value="UNDATED">Undated / unknown timezone</option>
        </select>
      </div>

      {/* Dated Chronological Section (Grouped by Date) */}
      {timeMode !== 'UNDATED' && (
        <div className="space-y-3">
          <div className="text-[10px] font-mono uppercase text-emerald-400 font-bold">
            Chronological Activities (UTC-sorted, grouped by date)
          </div>
          {groupedDated.length === 0 ? (
            <div className="text-xs text-slate-500 bg-slate-950/60 border border-slate-800 rounded-lg p-3">
              No chronologically dated activities match the current filters.
            </div>
          ) : (
            groupedDated.map((group) => (
              <div key={group.dateKey} className="space-y-1.5">
                <div className="text-[11px] font-mono font-bold text-cyan-300 bg-slate-950 border border-slate-800 rounded px-2.5 py-1 inline-block">
                  {group.dateKey} ({group.rows.length})
                </div>
                <div className="space-y-1.5">
                  {group.rows.map((row) => renderActivityRow(row, { isTechnicalView, onOpenEvidence }))}
                </div>
              </div>
            ))
          )}

          {totalPages > 1 && (
            <div className="flex items-center justify-between pt-1 text-xs text-slate-400">
              <span>Page {safePage} of {totalPages}</span>
              <div className="flex gap-2">
                <button type="button" disabled={safePage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))} className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 disabled:opacity-40">Prev</button>
                <button type="button" disabled={safePage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))} className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 disabled:opacity-40">Next</button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Separate Undated / Unknown Timezone Section */}
      {timeMode !== 'DATED' && undatedList.length > 0 && (
        <div className="space-y-2 pt-3 border-t border-slate-800">
          <div className="text-[10px] font-mono uppercase text-amber-300 font-bold">
            Undated / Unknown Timezone Records ({undatedList.length}) — Not sorted as confirmed UTC
          </div>
          <div className="space-y-1.5 max-h-[360px] overflow-y-auto pr-1">
            {undatedList.map((row) => renderActivityRow(row, { isTechnicalView, onOpenEvidence }))}
          </div>
        </div>
      )}
    </div>
  );
}
