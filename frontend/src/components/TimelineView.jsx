import React, { useState, useEffect, useMemo, useRef } from 'react';
import {
  Clock, AlertTriangle, FileText,
  Terminal, Search, ChevronRight, X, Info, RefreshCw
} from 'lucide-react';
import { fetchTimeline as fetchTimelineApi } from '../services/api';
import { explainTimelineEvent } from '../utils/investigationExplainer';
import ReconstructedActivitiesPanel from './ReconstructedActivitiesPanel';

const EMPTY_TIMELINE = {
  dated_events: [],
  undated_activity: [],
  total_dated: 0,
  total_undated: 0,
  total_events: 0,
  case_profile: null,
};

function getCategoryBadgeClass(category) {
  switch (category) {
    case 'AUTHENTICATION':
      return 'bg-rose-950 text-rose-300 border border-rose-800';
    case 'SYSTEM_ACTIVITY':
      return 'bg-blue-950 text-blue-300 border border-blue-800';
    case 'NETWORK_ACTIVITY':
      return 'bg-indigo-950 text-indigo-300 border border-indigo-800';
    case 'BROWSER_HISTORY':
      return 'bg-cyan-950 text-cyan-300 border border-cyan-800';
    case 'COOKIE_METADATA':
    case 'CACHE_OR_COOKIE_METADATA':
      return 'bg-amber-950 text-amber-300 border border-amber-800';
    case 'REGISTRY_METADATA':
      return 'bg-purple-950 text-purple-300 border border-purple-800';
    case 'COMMUNICATION_METADATA':
    case 'COMMUNICATION_ACTIVITY':
      return 'bg-sky-950 text-sky-300 border border-sky-800';
    case 'CONFIGURATION_RECORD':
      return 'bg-slate-800 text-slate-300 border border-slate-700';
    case 'FILE_METADATA':
      return 'bg-teal-950 text-teal-300 border border-teal-800';
    default:
      return 'bg-emerald-950 text-emerald-300 border border-emerald-800';
  }
}

function formatBucketLabel(bucket) {
  return bucket ? bucket.replace(/_/g, ' ') : '';
}

function getUndatedDisplayText(evt) {
  if (evt.raw_event) return evt.raw_event;
  if (evt.normalized_description) return evt.normalized_description;
  if (Array.isArray(evt.warnings) && evt.warnings.length > 0) return evt.warnings.join(' | ');
  if (evt.artifact_type || evt.status) {
    return `${evt.artifact_type || 'Artifact'} (${evt.status || 'DIAGNOSTIC'})`;
  }
  return evt.source_filename || 'Undated record';
}

function getUndatedBadgeLabel(evt, isWindowsCase) {
  if (evt.timeline_bucket === 'parser_diagnostics') {
    return `DIAGNOSTIC${evt.status ? ` • ${evt.status}` : ''}`;
  }
  if (evt.event_type) return evt.event_type.replace(/_/g, ' ');
  if (evt.category) return evt.category.replace(/_/g, ' ');
  if (evt.timeline_bucket) return formatBucketLabel(evt.timeline_bucket).toUpperCase();
  return isWindowsCase ? 'UNDATED OBSERVATION' : 'Interactive Command';
}

export default function TimelineView({ activeCase, orchestratorResults, isTechnicalView = false, onOpenEvidence }) {
  const [timelineData, setTimelineData] = useState(EMPTY_TIMELINE);
  const [isLoading, setIsLoading] = useState(false);
  const [loadError, setLoadError] = useState(null);
  const [usingFallback, setUsingFallback] = useState(false);
  const [retryCount, setRetryCount] = useState(0);
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedUndatedFilter, setSelectedUndatedFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [activeTab, setActiveTab] = useState('DATED'); // 'DATED' or 'UNDATED'
  const [timelineMode, setTimelineMode] = useState('original'); // 'original' | 'activities' | 'combined'
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 50;
  const reqGenRef = useRef(0);
  const latestOrchRef = useRef(orchestratorResults);
  latestOrchRef.current = orchestratorResults;

  const caseId = activeCase?.id || activeCase?.case_id;
  const isWindowsCase =
    activeCase?.case_profile === 'WINDOWS_SCHARDT_004' ||
    activeCase?.case_number === 'CASE-2004-NIST-SCHARDT-004' ||
    timelineData.case_profile === 'WINDOWS_SCHARDT_004';

  useEffect(() => {
    if (!caseId) return;

    // Reset state immediately on case switch to prevent stale cross-case mixing
    setTimelineData(EMPTY_TIMELINE);
    setLoadError(null);
    setUsingFallback(false);
    setSelectedCategory('ALL');
    setSelectedUndatedFilter('ALL');
    setSearchTerm('');
    setSelectedEvent(null);
    setActiveTab('DATED');
    setTimelineMode('original');
    setCurrentPage(1);

    reqGenRef.current += 1;
    const gen = reqGenRef.current;
    const controller = new AbortController();
    let isMounted = true;

    const loadTimeline = async () => {
      setIsLoading(true);
      try {
        const data = await fetchTimelineApi(caseId, { signal: controller.signal });
        if (isMounted && gen === reqGenRef.current && data) {
          const dated = Array.isArray(data.dated_events) ? data.dated_events : [];
          const undated = Array.isArray(data.undated_activity) ? data.undated_activity : [];
          setTimelineData({
            dated_events: dated,
            undated_activity: undated,
            total_dated: data.total_dated ?? dated.length,
            total_undated: data.total_undated ?? undated.length,
            total_events: data.total_events ?? (dated.length + undated.length),
            case_profile: data.case_profile || null,
          });
          setLoadError(null);
          setUsingFallback(false);
        }
      } catch (err) {
        if (err?.name === 'AbortError' || controller.signal.aborted) {
          return;
        }
        console.error('Failed to load timeline from API:', err);
        const currentOrch = latestOrchRef.current;
        const orchMatchesCase = currentOrch?.investigation_run?.case_id === caseId;
        const fallbackDated = orchMatchesCase && Array.isArray(currentOrch?.correlations?.timeline_events)
          ? currentOrch.correlations.timeline_events
          : [];
        const fallbackUndated = orchMatchesCase && Array.isArray(currentOrch?.correlations?.undated_activity)
          ? currentOrch.correlations.undated_activity
          : [];

        if (isMounted && gen === reqGenRef.current) {
          if (fallbackDated.length > 0 || fallbackUndated.length > 0) {
            setTimelineData({
              dated_events: fallbackDated,
              undated_activity: fallbackUndated,
              total_dated: fallbackDated.length,
              total_undated: fallbackUndated.length,
              total_events: fallbackDated.length + fallbackUndated.length,
              case_profile: currentOrch?.case_profile || null,
            });
            setUsingFallback(true);
          }
          setLoadError(err?.message || 'Failed to load timeline from backend API.');
        }
      } finally {
        if (isMounted && gen === reqGenRef.current) {
          setIsLoading(false);
        }
      }
    };

    loadTimeline();
    return () => {
      isMounted = false;
      controller.abort();
    };
  }, [caseId, retryCount]);

  // Dynamic categories from actual loaded events (supports both Linux and Windows 6-bucket categories)
  const availableCategories = useMemo(() => {
    const s = new Set();
    timelineData.dated_events.forEach((ev) => {
      if (ev.category) s.add(ev.category);
      if (ev.timeline_bucket) s.add(ev.timeline_bucket);
    });
    return ['ALL', ...Array.from(s).sort()];
  }, [timelineData.dated_events]);

  // Dynamic bucket/category filter for undated / unknown-tz records
  const availableUndatedFilters = useMemo(() => {
    const s = new Set();
    timelineData.undated_activity.forEach((ev) => {
      if (ev.timeline_bucket) s.add(ev.timeline_bucket);
      if (ev.category) s.add(ev.category);
    });
    return ['ALL', ...Array.from(s).sort()];
  }, [timelineData.undated_activity]);

  // Filter dated events
  const filteredDated = useMemo(() => {
    const q = searchTerm.toLowerCase();
    return timelineData.dated_events.filter((ev) => {
      const matchesCat =
        selectedCategory === 'ALL' ||
        ev.category === selectedCategory ||
        ev.timeline_bucket === selectedCategory;
      const matchesSearch =
        !q ||
        ev.normalized_description?.toLowerCase().includes(q) ||
        ev.event_type?.toLowerCase().includes(q) ||
        ev.source_filename?.toLowerCase().includes(q) ||
        ev.actor?.toLowerCase().includes(q) ||
        ev.target?.toLowerCase().includes(q) ||
        ev.timestamp_source?.toLowerCase().includes(q);
      return matchesCat && matchesSearch;
    });
  }, [timelineData.dated_events, selectedCategory, searchTerm]);

  // Filter undated activity (including parser_diagnostics and unknown-timezone records)
  const filteredUndated = useMemo(() => {
    const q = searchTerm.toLowerCase();
    return timelineData.undated_activity.filter((ev) => {
      const matchesGroup =
        selectedUndatedFilter === 'ALL' ||
        ev.timeline_bucket === selectedUndatedFilter ||
        ev.category === selectedUndatedFilter;
      const warningsText = Array.isArray(ev.warnings) ? ev.warnings.join(' ').toLowerCase() : '';
      const matchesSearch =
        !q ||
        ev.normalized_description?.toLowerCase().includes(q) ||
        ev.raw_event?.toLowerCase().includes(q) ||
        ev.source_filename?.toLowerCase().includes(q) ||
        ev.timeline_bucket?.toLowerCase().includes(q) ||
        ev.event_type?.toLowerCase().includes(q) ||
        ev.artifact_type?.toLowerCase().includes(q) ||
        ev.actor?.toLowerCase().includes(q) ||
        ev.target?.toLowerCase().includes(q) ||
        warningsText.includes(q);
      return matchesGroup && matchesSearch;
    });
  }, [timelineData.undated_activity, selectedUndatedFilter, searchTerm]);

  const activeList = activeTab === 'DATED' ? filteredDated : filteredUndated;
  const totalPages = Math.max(1, Math.ceil(activeList.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const pagedDated = filteredDated.slice((safePage - 1) * pageSize, safePage * pageSize);
  const pagedUndated = filteredUndated.slice((safePage - 1) * pageSize, safePage * pageSize);

  const handleTabSwitch = (tab) => {
    if (tab === activeTab) return;
    setActiveTab(tab);
    setCurrentPage(1);
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* 1. Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm">
        <div className="flex items-center space-x-3">
          <div className="bg-cyan-950 p-2.5 rounded-lg border border-cyan-800/80 text-cyan-400">
            <Clock className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-wider">
              Forensic Master Timeline
            </h2>
            <p className="text-[11px] text-slate-400 font-sans">
              Evidence-based chronological sequence • Case: {activeCase?.case_number || activeCase?.id}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
            DATED EVENTS: <span className="font-bold text-cyan-300">{timelineData.total_dated}</span>
          </div>
          <div className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
            {isWindowsCase ? 'UNDATED / UNKNOWN-TZ:' : 'UNDATED SHELL:'}{' '}
            <span className="font-bold text-amber-300">{timelineData.total_undated}</span>
          </div>
        </div>
      </div>

      {/* 1.5 View Mode Switcher (Original / Reconstructed Activities / Combined) */}
      {isWindowsCase && (
        <div
          role="tablist"
          aria-label="Timeline view mode"
          className="inline-flex flex-wrap items-center gap-1 bg-slate-900 border border-slate-800 p-1 rounded-xl"
        >
          {[
            { id: 'original', label: `Original Timeline (${timelineData.total_events || 0})` },
            { id: 'activities', label: 'Reconstructed Activities' },
            { id: 'combined', label: 'Combined View' },
          ].map((m) => (
            <button
              key={m.id}
              type="button"
              role="tab"
              aria-selected={timelineMode === m.id}
              onClick={() => setTimelineMode(m.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
                timelineMode === m.id
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-700 font-bold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {m.label}
            </button>
          ))}
        </div>
      )}

      {/* Supplemental Reconstructed Activities View */}
      {isWindowsCase && timelineMode !== 'original' && (
        <ReconstructedActivitiesPanel
          activeCase={activeCase}
          onOpenEvidence={onOpenEvidence}
          isTechnicalView={isTechnicalView}
        />
      )}

      {/* 2. Controls & Tabs */}
      {(!isWindowsCase || timelineMode !== 'activities') && (
      <>
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 bg-slate-900/60 border border-slate-800 p-3 rounded-xl">
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => handleTabSwitch('DATED')}
            className={`px-3 py-1.5 text-xs font-mono rounded-lg transition-colors flex items-center gap-1.5 ${
              activeTab === 'DATED'
                ? 'bg-cyan-950 border border-cyan-700 text-cyan-300 font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            Chronological Timeline ({timelineData.total_dated})
          </button>
          <button
            onClick={() => handleTabSwitch('UNDATED')}
            className={`px-3 py-1.5 text-xs font-mono rounded-lg transition-colors flex items-center gap-1.5 ${
              activeTab === 'UNDATED'
                ? 'bg-amber-950 border border-amber-700 text-amber-300 font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            {isWindowsCase ? `Undated / Unknown-TZ (${timelineData.total_undated})` : `Undated Activity (${timelineData.total_undated})`}
          </button>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {activeTab === 'DATED' && (
            <select
              value={selectedCategory}
              onChange={(e) => { setSelectedCategory(e.target.value); setCurrentPage(1); }}
              className="bg-slate-950 border border-slate-800 text-slate-300 text-xs rounded-lg px-2.5 py-1.5 font-mono focus:outline-none focus:border-cyan-600"
            >
              {availableCategories.map((c) => (
                <option key={c} value={c}>
                  {c === 'ALL' ? 'All Categories' : c.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          )}

          {activeTab === 'UNDATED' && availableUndatedFilters.length > 2 && (
            <select
              value={selectedUndatedFilter}
              onChange={(e) => { setSelectedUndatedFilter(e.target.value); setCurrentPage(1); }}
              className="bg-slate-950 border border-slate-800 text-slate-300 text-xs rounded-lg px-2.5 py-1.5 font-mono focus:outline-none focus:border-amber-600"
            >
              {availableUndatedFilters.map((c) => (
                <option key={c} value={c}>
                  {c === 'ALL' ? 'All Groups' : c.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          )}

          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Filter events..."
              value={searchTerm}
              onChange={(e) => { setSearchTerm(e.target.value); setCurrentPage(1); }}
              className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg pl-8 pr-3 py-1.5 font-mono w-48 sm:w-64 focus:outline-none focus:border-cyan-600"
            />
          </div>
        </div>
      </div>

      {/* API Error Banner */}
      {loadError && (
        <div className="bg-rose-950/40 border border-rose-800/80 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div className="flex items-start gap-2.5 text-rose-200">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-mono font-bold uppercase tracking-wider text-rose-300">
                {usingFallback ? 'Timeline API Warning (Showing Cached Orchestrator Results)' : 'Failed to Load Timeline'}
              </div>
              <div className="text-[11px] text-rose-200/80 mt-0.5 font-mono break-all">{loadError}</div>
            </div>
          </div>
          <button
            onClick={() => setRetryCount((c) => c + 1)}
            disabled={isLoading}
            className="px-3 py-1.5 bg-rose-900/60 hover:bg-rose-800/80 border border-rose-700 text-rose-100 rounded-lg font-mono text-[11px] flex items-center gap-1.5 shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Retry
          </button>
        </div>
      )}

      {/* 3. Main Content Area */}
      {isLoading ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center space-y-3">
          <div className="w-7 h-7 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin mx-auto" />
          <div className="text-xs font-mono text-slate-300 uppercase tracking-wider">
            Loading Forensic Timeline...
          </div>
          <p className="text-[11px] text-slate-500 font-sans">
            Retrieving persisted timeline records for {activeCase?.case_number || caseId}.
          </p>
        </div>
      ) : timelineData.total_events === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center max-w-lg mx-auto space-y-3">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <h3 className="text-sm font-bold text-slate-200 uppercase font-mono">No Timeline Events Available</h3>
          <p className="text-xs text-slate-400">
            {isWindowsCase
              ? 'No persisted Windows timeline records were returned for this case. Try retrying or verify that Case 004 timeline records exist.'
              : 'No timestamped artifacts were found or ingested for this case. Ingest auth.log, syslog, or timeline.csv to reconstruct event streams.'}
          </p>
        </div>
      ) : activeTab === 'DATED' ? (
        /* Chronological Dated Events View */
        <div className="space-y-3">
          <div className="bg-slate-950/70 border border-slate-800 p-2.5 rounded-lg text-xs font-mono text-slate-400 flex items-center justify-between gap-2 flex-wrap">
            <span>
              SHOWING {filteredDated.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filteredDated.length)} OF {filteredDated.length} DATED EVENTS (PAGE {safePage}/{totalPages})
            </span>
            <div className="flex items-center gap-2">
              <button
                disabled={safePage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="px-2 py-0.5 bg-slate-900 border border-slate-700 rounded disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="px-2 py-0.5 bg-slate-900 border border-slate-700 rounded disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {pagedDated.map((evt, idx) => {
              const ex = explainTimelineEvent(evt, isWindowsCase);
              return (
              <div
                key={`${evt.timeline_bucket || 'dated'}-${evt.event_id || 'no-id'}-${(safePage - 1) * pageSize + idx}`}
                onClick={() => setSelectedEvent(evt)}
                className="bg-slate-900 border border-slate-800 hover:border-cyan-500/50 transition-all p-3.5 rounded-xl cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="bg-slate-950 border border-slate-800 p-2 rounded-lg text-cyan-400 font-mono text-[11px] shrink-0 text-center w-40 sm:w-44">
                    <div className="break-all leading-tight">
                      {evt.event_timestamp ? evt.event_timestamp.replace('Z', '').replace('T', ' ') : 'NO TIME'}
                    </div>
                    <div className="text-[9px] text-slate-500 mt-0.5">
                      {evt.timestamp_timezone || 'UTC'}
                      {isTechnicalView && evt.timestamp_precision ? ` • ${evt.timestamp_precision}` : ''}
                    </div>
                  </div>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${ex.kindColor}`}>
                        {ex.recordKind}
                      </span>
                      {isTechnicalView && (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${getCategoryBadgeClass(evt.category)}`}>
                          {evt.event_type}
                        </span>
                      )}
                      {evt.category && isTechnicalView && (
                        <span className="text-[10px] font-mono text-slate-400 bg-slate-950 border border-slate-800 px-1.5 py-0.5 rounded">
                          {evt.category}
                        </span>
                      )}
                      {evt.timeline_bucket && isTechnicalView && (
                        <span className="text-[10px] font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800/70 px-1.5 py-0.5 rounded uppercase">
                          {formatBucketLabel(evt.timeline_bucket)}
                        </span>
                      )}
                      {evt.actor && (
                        <span className="text-slate-400 font-mono text-[11px]">
                          actor: <strong className="text-slate-200">{evt.actor}</strong>
                        </span>
                      )}
                      {evt.is_timestamp_ambiguous && evt.inferred_year && (
                        <span
                          title={evt.inferred_year_basis || 'Year inferred from case metadata; timezone assumed UTC'}
                          className="text-amber-400 text-[10px] bg-amber-950/50 border border-amber-800/80 px-1.5 py-0.2 rounded font-mono"
                        >
                          Inferred Year {evt.inferred_year} ({evt.timestamp_timezone || 'UTC'})
                        </span>
                      )}
                      {evt.is_timestamp_ambiguous && !evt.inferred_year && (
                        <span
                          title={`Timestamp uncertainty: source=${evt.timestamp_source || 'UNKNOWN'}, timezone=${evt.timestamp_timezone || 'UNKNOWN'}`}
                          className="text-amber-400 text-[10px] bg-amber-950/50 border border-amber-800/80 px-1.5 py-0.2 rounded font-mono"
                        >
                          Uncertain Time ({evt.timestamp_timezone || 'UNKNOWN'})
                        </span>
                      )}
                    </div>
                    <p className="text-slate-200 font-sans text-xs truncate">
                      {ex.plainDescription}
                    </p>
                    {!isTechnicalView ? (
                      <div className="text-[10px] font-sans text-slate-400 truncate">
                        {ex.caveat}
                      </div>
                    ) : evt.timestamp_source ? (
                      <div className="text-[10px] font-mono text-slate-500">
                        Source: {evt.timestamp_source}
                      </div>
                    ) : null}
                  </div>
                </div>

                <div className="flex items-center gap-2 text-right shrink-0">
                  <div className="text-[11px] font-mono text-slate-500">
                    {onOpenEvidence && evt.source_filename ? (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenEvidence(evt.source_evidence_id || evt.source_filename);
                        }}
                        className="text-cyan-400 hover:text-cyan-300 underline"
                      >
                        {evt.source_filename}
                      </button>
                    ) : (
                      <div>{evt.source_filename}</div>
                    )}
                    <div className="text-[10px] text-slate-600">{evt.source_line_reference}</div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-600" />
                </div>
              </div>
              );
            })}
          </div>
        </div>
      ) : (
        /* Undated / Unknown-Timezone Activity View */
        <div className="space-y-3">
          <div className="bg-amber-950/30 border border-amber-900/60 p-3 rounded-lg text-xs font-mono text-amber-300 flex items-start gap-2.5">
            <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong>
                {isWindowsCase
                  ? 'Undated & Unknown-Timezone Records'
                  : 'Undated Shell Activity Section'}
              </strong>
              <p className="text-[11px] text-amber-200/80 mt-0.5 font-sans">
                {isWindowsCase ? (
                  <>
                    These records lack a verified UTC timestamp — including mIRC local-time observations (<code className="font-mono">UNKNOWN_LOCAL</code>),
                    configuration entries, file metadata without timestamps, and parser diagnostics. Per digital forensic integrity rules,
                    UTC timestamps are never fabricated from unknown local times.
                  </>
                ) : (
                  <>
                    These shell commands were recorded in interactive bash history (<code className="font-mono">.bash_history</code>) with strict sequence order.
                    Per digital forensic integrity rules, timestamps are never fabricated, and recorded commands alone do not prove execution success.
                  </>
                )}
              </p>
            </div>
          </div>

          <div className="bg-slate-950/70 border border-slate-800 p-2.5 rounded-lg text-xs font-mono text-slate-400 flex items-center justify-between gap-2 flex-wrap">
            <span>
              SHOWING {filteredUndated.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filteredUndated.length)} OF {filteredUndated.length} {isWindowsCase ? 'UNDATED / UNKNOWN-TZ RECORDS' : 'UNDATED RECORDS'} (PAGE {safePage}/{totalPages})
            </span>
            <div className="flex items-center gap-2">
              <button
                disabled={safePage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="px-2 py-0.5 bg-slate-900 border border-slate-700 rounded disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="px-2 py-0.5 bg-slate-900 border border-slate-700 rounded disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>

          <div className="space-y-2">
            {pagedUndated.map((evt, idx) => (
              <div
                key={`${evt.timeline_bucket || 'undated'}-${evt.event_id || 'no-id'}-${(safePage - 1) * pageSize + idx}`}
                onClick={() => setSelectedEvent(evt)}
                className="bg-slate-900 border border-slate-800 hover:border-amber-500/50 transition-all p-3.5 rounded-xl cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span className="min-w-8 px-1.5 h-7 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center font-mono font-bold text-amber-400 shrink-0 text-[10px]">
                    #{evt.metadata?.sequence_number || ((safePage - 1) * pageSize + idx + 1)}
                  </span>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase ${
                        evt.timeline_bucket === 'parser_diagnostics'
                          ? 'bg-orange-950 text-orange-300 border border-orange-800'
                          : 'bg-slate-950 text-slate-400 border border-slate-800'
                      }`}>
                        {getUndatedBadgeLabel(evt, isWindowsCase)}
                      </span>
                      {evt.timeline_bucket && (
                        <span className="text-[10px] font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800/70 px-1.5 py-0.5 rounded uppercase">
                          {formatBucketLabel(evt.timeline_bucket)}
                        </span>
                      )}
                      {evt.timestamp_raw && evt.timestamp_raw !== 'NO_TIMESTAMP_RECORDED' && (
                        <span className="text-[10px] font-mono text-amber-300 bg-amber-950/50 border border-amber-800/70 px-1.5 py-0.5 rounded">
                          Raw: {evt.timestamp_raw} ({evt.timestamp_timezone || 'UNKNOWN'})
                        </span>
                      )}
                      {evt.is_timestamp_ambiguous && (
                        <span className="text-[10px] font-mono text-amber-400 bg-amber-950/40 border border-amber-800/60 px-1.5 py-0.5 rounded">
                          Ambiguous Timezone
                        </span>
                      )}
                    </div>
                    <p className="text-slate-100 font-mono text-xs font-medium truncate">
                      {getUndatedDisplayText(evt)}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-right shrink-0">
                  <div className="text-[11px] font-mono text-slate-500">
                    <div>{evt.source_filename}</div>
                    <div className="text-[10px] text-slate-600">{evt.source_line_reference || evt.source_path}</div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-600" />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. Event Detail Modal Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full max-h-[90vh] overflow-y-auto p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setSelectedEvent(null)}
              className="absolute right-4 top-4 p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-3">
              <div className="bg-cyan-950 p-2.5 rounded-xl border border-cyan-800 text-cyan-400">
                <FileText className="w-5 h-5" />
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 font-bold">
                  {selectedEvent.timeline_bucket === 'parser_diagnostics' ? 'Parser Diagnostic Record' : 'Forensic Event Details'}
                </span>
                <h3 className="text-sm font-bold text-slate-100 font-mono">
                  {selectedEvent.event_type || selectedEvent.artifact_type || 'RECORD'}
                </h3>
              </div>
            </div>

            <div className="space-y-3 text-xs font-mono">
              {(() => {
                const ex = explainTimelineEvent(selectedEvent, isWindowsCase);
                return (
                  <div className="bg-cyan-950/20 p-3 rounded-xl border border-cyan-900/50 space-y-1.5 font-sans">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${ex.kindColor}`}>
                        {ex.recordKind}
                      </span>
                      <span className="text-[11px] text-slate-400">{ex.whenLabel}</span>
                    </div>
                    <p className="text-slate-200 text-xs">{ex.plainDescription}</p>
                    <p className="text-[11px] text-slate-300"><strong>Why it may matter:</strong> {ex.whyItMayMatter}</p>
                    <p className="text-[11px] text-amber-300/90"><strong>Caution / Limit:</strong> {ex.caveat}</p>
                  </div>
                );
              })()}
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1.5">
                <div className="text-[10px] uppercase text-slate-500 font-bold">Normalized Description</div>
                <div className="text-slate-200">{selectedEvent.normalized_description || getUndatedDisplayText(selectedEvent)}</div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">
                    {selectedEvent.event_timestamp ? `Timestamp (${selectedEvent.timestamp_timezone || 'UTC'})` : 'Timestamp'}
                  </span>
                  <span className="text-cyan-300 font-bold">
                    {selectedEvent.event_timestamp || (isWindowsCase ? 'UNDATED / UNKNOWN-TZ (Not Fabricated)' : 'UNDATED (Sequence Only)')}
                  </span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">Raw Artifact Timestamp</span>
                  <span className="text-slate-300">{selectedEvent.timestamp_raw || 'None'}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">Category / Precision / Timezone</span>
                  <span className="text-slate-300">
                    {selectedEvent.category || selectedEvent.artifact_type || 'GENERAL'} • {selectedEvent.timestamp_precision || 'UNKNOWN'} ({selectedEvent.timestamp_timezone || 'UNKNOWN'})
                  </span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">Verification / Status</span>
                  <span className="text-emerald-300">
                    {selectedEvent.verification_status || selectedEvent.status || 'DIRECTLY_OBSERVED'}
                  </span>
                </div>
                {selectedEvent.timeline_bucket && (
                  <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Timeline Bucket</span>
                    <span className="text-indigo-300 uppercase">{formatBucketLabel(selectedEvent.timeline_bucket)}</span>
                  </div>
                )}
                {selectedEvent.timestamp_source && (
                  <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Timestamp Source</span>
                    <span className="text-slate-300">{selectedEvent.timestamp_source}</span>
                  </div>
                )}
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">Source File</span>
                  {onOpenEvidence && selectedEvent.source_filename ? (
                    <button
                      type="button"
                      onClick={() => {
                        const target = selectedEvent.source_evidence_id || selectedEvent.source_filename;
                        setSelectedEvent(null);
                        onOpenEvidence(target);
                      }}
                      className="text-cyan-400 hover:text-cyan-300 underline break-all text-left"
                    >
                      {selectedEvent.source_filename}
                    </button>
                  ) : (
                    <span className="text-slate-300 break-all">{selectedEvent.source_filename}</span>
                  )}
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 block uppercase">
                    {isWindowsCase ? 'Source Reference' : 'Line Reference'}
                  </span>
                  <span className="text-slate-300 break-all">
                    {selectedEvent.source_line_reference || selectedEvent.source_path || 'None'}
                  </span>
                </div>
              </div>

              {Array.isArray(selectedEvent.warnings) && selectedEvent.warnings.length > 0 && (
                <div className="bg-amber-950/30 p-3 rounded-xl border border-amber-800/70 space-y-1">
                  <div className="text-[10px] uppercase text-amber-400 font-bold">Parser Warnings</div>
                  <ul className="list-disc list-inside text-[11px] text-amber-200/90 space-y-0.5">
                    {selectedEvent.warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedEvent.raw_event && (
                <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1">
                  <div className="text-[10px] uppercase text-slate-500 font-bold">Raw Observation</div>
                  <div className="text-slate-300 bg-slate-900 p-2 rounded border border-slate-800 text-[11px] overflow-x-auto break-all">
                    {selectedEvent.raw_event}
                  </div>
                </div>
              )}

              {selectedEvent.provenance && (
                <div className="bg-slate-950 p-3 rounded-xl border border-slate-800 space-y-1">
                  <div className="text-[10px] uppercase text-slate-500 font-bold">Provenance Metadata</div>
                  <pre className="text-[10px] text-slate-400 bg-slate-900 p-2 rounded border border-slate-800 overflow-x-auto">
                    {JSON.stringify(selectedEvent.provenance, null, 2)}
                  </pre>
                </div>
              )}
            </div>

            <div className="pt-2 flex justify-end">
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-mono font-bold transition"
              >
                Close Details
              </button>
            </div>
          </div>
        </div>
      )}
      </>
      )}
    </div>
  );
}
