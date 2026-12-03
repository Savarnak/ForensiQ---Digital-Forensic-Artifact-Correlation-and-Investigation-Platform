import React, { useState, useEffect } from 'react';
import {
  Clock, AlertTriangle, FileText,
  Terminal, Search, ChevronRight, X, Info
} from 'lucide-react';
import { fetchTimeline as fetchTimelineApi } from '../services/api';

export default function TimelineView({ activeCase, orchestratorResults }) {
  const [timelineData, setTimelineData] = useState({
    dated_events: [],
    undated_activity: [],
    total_dated: 0,
    total_undated: 0,
    total_events: 0
  });
  const [isLoading, setIsLoading] = useState(false);
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [activeTab, setActiveTab] = useState('DATED'); // 'DATED' or 'UNDATED'

  const caseId = activeCase?.id || activeCase?.case_id;

  useEffect(() => {
    if (!caseId) return;

    let isMounted = true;
    const loadTimeline = async () => {
      setIsLoading(true);
      try {
        const data = await fetchTimelineApi(caseId);
        if (isMounted && data) {
          setTimelineData({
            dated_events: data.dated_events || [],
            undated_activity: data.undated_activity || [],
            total_dated: data.total_dated ?? (data.dated_events?.length || 0),
            total_undated: data.total_undated ?? (data.undated_activity?.length || 0),
            total_events: data.total_events ?? ((data.dated_events?.length || 0) + (data.undated_activity?.length || 0))
          });
        }
      } catch (err) {
        console.error('Failed to load timeline from API, checking orchestratorResults fallback:', err);
        const fallbackDated = orchestratorResults?.correlations?.timeline_events || [];
        const fallbackUndated = orchestratorResults?.correlations?.undated_activity || [];
        if (isMounted) {
          setTimelineData({
            dated_events: fallbackDated,
            undated_activity: fallbackUndated,
            total_dated: fallbackDated.length,
            total_undated: fallbackUndated.length,
            total_events: fallbackDated.length + fallbackUndated.length
          });
        }
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    loadTimeline();
    return () => { isMounted = false; };
  }, [caseId, orchestratorResults]);

  // Filter dated events
  const filteredDated = timelineData.dated_events.filter(ev => {
    const matchesCat = selectedCategory === 'ALL' || ev.category === selectedCategory;
    const matchesSearch = !searchTerm ||
      ev.normalized_description?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.event_type?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.source_filename?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.actor?.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesCat && matchesSearch;
  });

  // Filter undated activity
  const filteredUndated = timelineData.undated_activity.filter(ev => {
    return !searchTerm ||
      ev.normalized_description?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.raw_event?.toLowerCase().includes(searchTerm.toLowerCase()) ||
      ev.source_filename?.toLowerCase().includes(searchTerm.toLowerCase());
  });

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

        <div className="flex items-center gap-2">
          <div className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
            DATED EVENTS: <span className="font-bold text-cyan-300">{timelineData.total_dated}</span>
          </div>
          <div className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
            UNDATED SHELL: <span className="font-bold text-amber-300">{timelineData.total_undated}</span>
          </div>
        </div>
      </div>

      {/* 2. Controls & Tabs */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 bg-slate-900/60 border border-slate-800 p-3 rounded-xl">
        <div className="flex items-center gap-2">
          <button
            onClick={() => setActiveTab('DATED')}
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
            onClick={() => setActiveTab('UNDATED')}
            className={`px-3 py-1.5 text-xs font-mono rounded-lg transition-colors flex items-center gap-1.5 ${
              activeTab === 'UNDATED'
                ? 'bg-amber-950 border border-amber-700 text-amber-300 font-bold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            Undated Activity ({timelineData.total_undated})
          </button>
        </div>

        <div className="flex items-center gap-2">
          {activeTab === 'DATED' && (
            <select
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value)}
              className="bg-slate-950 border border-slate-800 text-slate-300 text-xs rounded-lg px-2.5 py-1.5 font-mono focus:outline-none focus:border-cyan-600"
            >
              <option value="ALL">All Categories</option>
              <option value="AUTHENTICATION">Authentication</option>
              <option value="SYSTEM_ACTIVITY">System Activity</option>
              <option value="FILESYSTEM_ACTIVITY">Filesystem Activity</option>
            </select>
          )}

          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Filter events..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="bg-slate-950 border border-slate-800 text-slate-200 text-xs rounded-lg pl-8 pr-3 py-1.5 font-mono w-48 sm:w-64 focus:outline-none focus:border-cyan-600"
            />
          </div>
        </div>
      </div>

      {/* 3. Main Content Area */}
      {timelineData.total_events === 0 && !isLoading ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center max-w-lg mx-auto space-y-3">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <h3 className="text-sm font-bold text-slate-200 uppercase font-mono">No Timeline Events Available</h3>
          <p className="text-xs text-slate-400">
            No timestamped artifacts were found or ingested for this case. Ingest auth.log, syslog, or timeline.csv to reconstruct event streams.
          </p>
        </div>
      ) : activeTab === 'DATED' ? (
        /* Chronological Dated Events View */
        <div className="space-y-3">
          <div className="bg-slate-950/70 border border-slate-850 p-2.5 rounded-lg text-xs font-mono text-slate-400 flex items-center justify-between">
            <span>SHOWING {filteredDated.length} OF {timelineData.total_dated} DATED EVENTS</span>
            <span className="text-[11px] text-slate-500">SORTED CHRONOLOGICALLY (UTC)</span>
          </div>

          <div className="space-y-2">
            {filteredDated.map((evt, idx) => (
              <div
                key={evt.event_id || idx}
                onClick={() => setSelectedEvent(evt)}
                className="bg-slate-900 border border-slate-800 hover:border-cyan-500/50 transition-all p-3.5 rounded-xl cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="bg-slate-950 border border-slate-800 p-2 rounded-lg text-cyan-400 font-mono text-[11px] shrink-0 text-center w-28">
                    {evt.event_timestamp ? evt.event_timestamp.replace('Z', '').replace('T', ' ') : 'NO TIME'}
                  </div>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                        evt.category === 'AUTHENTICATION' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                        evt.category === 'SYSTEM_ACTIVITY' ? 'bg-blue-950 text-blue-300 border border-blue-800' :
                        'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      }`}>
                        {evt.event_type}
                      </span>
                      {evt.category && (
                        <span className="text-[10px] font-mono text-slate-400 bg-slate-950 border border-slate-800 px-1.5 py-0.5 rounded">
                          {evt.category}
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
                    </div>
                    <p className="text-slate-200 font-mono text-xs truncate">
                      {evt.normalized_description || evt.raw_event}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-right shrink-0">
                  <div className="text-[11px] font-mono text-slate-500">
                    <div>{evt.source_filename}</div>
                    <div className="text-[10px] text-slate-600">{evt.source_line_reference}</div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-slate-600" />
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        /* Undated Shell Activity View */
        <div className="space-y-3">
          <div className="bg-amber-950/30 border border-amber-900/60 p-3 rounded-lg text-xs font-mono text-amber-300 flex items-start gap-2.5">
            <Info className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong>Undated Shell Activity Section</strong>
              <p className="text-[11px] text-amber-200/80 mt-0.5 font-sans">
                These shell commands were recorded in interactive bash history (<code className="font-mono">.bash_history</code>) with strict sequence order.
                Per digital forensic integrity rules, timestamps are never fabricated, and recorded commands alone do not prove execution success.
              </p>
            </div>
          </div>

          <div className="space-y-2">
            {filteredUndated.map((evt, idx) => (
              <div
                key={evt.event_id || idx}
                onClick={() => setSelectedEvent(evt)}
                className="bg-slate-900 border border-slate-800 hover:border-amber-500/50 transition-all p-3.5 rounded-xl cursor-pointer flex items-center justify-between gap-3 text-xs"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span className="w-7 h-7 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center font-mono font-bold text-amber-400 shrink-0">
                    #{evt.metadata?.sequence_number || idx + 1}
                  </span>
                  <div className="min-w-0 space-y-0.5">
                    <span className="text-[10px] font-mono text-slate-500 uppercase">Interactive Command</span>
                    <p className="text-slate-100 font-mono text-xs font-bold truncate">
                      {evt.raw_event || evt.normalized_description}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-right shrink-0">
                  <div className="text-[11px] font-mono text-slate-500">
                    <div>{evt.source_filename}</div>
                    <div className="text-[10px] text-slate-600">{evt.source_line_reference}</div>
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
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full p-6 space-y-4 shadow-2xl relative">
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
                  Forensic Event Details
                </span>
                <h3 className="text-sm font-bold text-slate-100 font-mono">
                  {selectedEvent.event_type}
                </h3>
              </div>
            </div>

            <div className="space-y-3 text-xs font-mono">
              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1.5">
                <div className="text-[10px] uppercase text-slate-500 font-bold">Normalized Description</div>
                <div className="text-slate-200">{selectedEvent.normalized_description}</div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Timestamp (UTC)</span>
                  <span className="text-cyan-300 font-bold">{selectedEvent.event_timestamp || 'UNDATED (Sequence Only)'}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Raw Artifact Timestamp</span>
                  <span className="text-slate-300">{selectedEvent.timestamp_raw || 'None'}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Category / Precision / Timezone</span>
                  <span className="text-slate-300">
                    {selectedEvent.category || 'GENERAL'} • {selectedEvent.timestamp_precision || 'UNKNOWN'} ({selectedEvent.timestamp_timezone || 'UTC'})
                  </span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Verification Status</span>
                  <span className="text-emerald-300">{selectedEvent.verification_status || 'DIRECTLY_OBSERVED'}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Source File</span>
                  <span className="text-slate-300">{selectedEvent.source_filename}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-850">
                  <span className="text-[10px] text-slate-500 block uppercase">Line Reference</span>
                  <span className="text-slate-300">{selectedEvent.source_line_reference}</span>
                </div>
              </div>

              <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
                <div className="text-[10px] uppercase text-slate-500 font-bold">Raw Observation</div>
                <div className="text-slate-300 bg-slate-900 p-2 rounded border border-slate-800 text-[11px] overflow-x-auto">
                  {selectedEvent.raw_event}
                </div>
              </div>

              {selectedEvent.provenance && (
                <div className="bg-slate-950 p-3 rounded-xl border border-slate-850 space-y-1">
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
    </div>
  );
}
