import React, { useState, useEffect, useMemo } from 'react';
import {
  Calendar,
  Clock,
  AlertTriangle,
  CheckCircle,
  Info,
  MapPin,
  Tag,
  Search,
  Filter,
  FileText,
  HelpCircle,
  ShieldAlert,
  ChevronRight,
  ExternalLink,
  X
} from 'lucide-react';
import { fetchTimeline } from '../services/api';

export default function TimelineView({ activeCase, orchestratorResults }) {
  const [timelineData, setTimelineData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [filterSource, setFilterSource] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [filterAnomalyOnly, setFilterAnomalyOnly] = useState(false);

  useEffect(() => {
    if (activeCase?.id) {
      loadTimeline();
    }
  }, [activeCase?.id, orchestratorResults]);

  const loadTimeline = async () => {
    setLoading(true);
    try {
      const data = await fetchTimeline(activeCase.id);
      setTimelineData(data);
    } catch (err) {
      console.error('Error loading timeline:', err);
    } finally {
      setLoading(false);
    }
  };

  const rawEvents = useMemo(() => {
    return timelineData?.timeline || orchestratorResults?.correlations?.timeline_events || [];
  }, [timelineData, orchestratorResults]);

  const overlaps = timelineData?.temporal_overlaps || [];
  const gaps = timelineData?.suspicious_gaps || [];
  const conflicts = timelineData?.conflicting_timestamps || [];

  // Filter sources and event types dynamically
  const sources = useMemo(() => {
    return ['ALL', ...new Set(rawEvents.map((e) => e.source_evidence).filter(Boolean))];
  }, [rawEvents]);

  const eventTypes = useMemo(() => {
    return ['ALL', ...new Set(rawEvents.map((e) => e.event_type).filter(Boolean))];
  }, [rawEvents]);

  // Filter events
  const filteredEvents = useMemo(() => {
    return rawEvents.filter((evt) => {
      const matchesSource = filterSource === 'ALL' || evt.source_evidence === filterSource;
      const matchesType = filterType === 'ALL' || evt.event_type === filterType;
      const hasAnomaly = (evt.anomalies && evt.anomalies.length > 0) || false;
      const matchesAnomaly = !filterAnomalyOnly || hasAnomaly;

      const q = searchQuery.toLowerCase();
      const matchesSearch =
        !searchQuery ||
        (evt.description && evt.description.toLowerCase().includes(q)) ||
        (evt.explanation && evt.explanation.toLowerCase().includes(q)) ||
        (evt.timestamp && evt.timestamp.toLowerCase().includes(q)) ||
        (evt.source_evidence && evt.source_evidence.toLowerCase().includes(q));

      return matchesSource && matchesType && matchesAnomaly && matchesSearch;
    });
  }, [rawEvents, filterSource, filterType, filterAnomalyOnly, searchQuery]);

  const isKnownTimestamp = (ts) => {
    if (!ts || ts === 'UNKNOWN' || ts === 'N/A' || ts === 'null') return false;
    // Check if timestamp parses into valid date
    const d = new Date(ts);
    return !isNaN(d.getTime());
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Calendar className="w-5 h-5 text-cyan-400" />
            Chronological Forensic Investigation Timeline ({rawEvents.length} Events)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Deterministic temporal sequencing preserving timestamp fidelity, source artifact provenance, and temporal anomaly flags.
          </p>
        </div>

        <button
          onClick={loadTimeline}
          disabled={loading}
          className="text-xs font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 px-3 py-1.5 rounded-lg transition"
        >
          {loading ? 'Reconstructing...' : 'Refresh Timeline'}
        </button>
      </div>

      {/* Temporal Anomalies Alert Banner */}
      {(overlaps.length > 0 || gaps.length > 0 || conflicts.length > 0) && (
        <div className="bg-amber-950/40 border border-amber-800/60 rounded-xl p-4 space-y-3 font-mono text-xs">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-amber-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              Detected Temporal Anomalies & Integrity Warnings
            </h3>
            <button
              onClick={() => setFilterAnomalyOnly(!filterAnomalyOnly)}
              className={`px-2 py-0.5 rounded text-[10px] border transition ${
                filterAnomalyOnly
                  ? 'bg-amber-500 text-slate-950 font-bold border-amber-400'
                  : 'bg-slate-900 text-amber-300 border-amber-800'
              }`}
            >
              {filterAnomalyOnly ? 'Showing Anomalies Only (Active)' : 'Filter To Anomalies Only'}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="bg-slate-950/80 p-3 rounded-lg border border-amber-900/60">
              <span className="text-amber-400 font-bold block mb-1">Temporal Overlaps ({overlaps.length})</span>
              <p className="text-[11px] text-slate-400">Events within 60s across distinct evidence files suggesting simultaneous activity.</p>
            </div>

            <div className="bg-slate-950/80 p-3 rounded-lg border border-amber-900/60">
              <span className="text-amber-400 font-bold block mb-1">Suspicious Inactivity Gaps ({gaps.length})</span>
              <p className="text-[11px] text-slate-400">Unexplained communications lapses exceeding 10 minutes during active operations.</p>
            </div>

            <div className="bg-slate-950/80 p-3 rounded-lg border border-amber-900/60">
              <span className="text-amber-400 font-bold block mb-1">Conflicting Timestamps ({conflicts.length})</span>
              <p className="text-[11px] text-slate-400">Chronological timestamps with conflicting physical locations or speed violations.</p>
            </div>
          </div>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3 font-mono text-xs">
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search timeline descriptions, explanations, sources..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center space-x-2">
          {/* Source Artifact Filter */}
          <select
            value={filterSource}
            onChange={(e) => setFilterSource(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-300 focus:outline-none"
          >
            {sources.map((s) => (
              <option key={s} value={s}>
                {s === 'ALL' ? 'ALL EVIDENCE SOURCES' : `Source: ${s}`}
              </option>
            ))}
          </select>

          {/* Event Type Filter */}
          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-300 focus:outline-none"
          >
            {eventTypes.map((t) => (
              <option key={t} value={t}>
                {t === 'ALL' ? 'ALL EVENT TYPES' : `Type: ${t}`}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Timeline Stream & Detail Modal */}
      {filteredEvents.length === 0 ? (
        <div className="text-center py-12 bg-slate-950/40 border border-dashed border-slate-800 rounded-xl text-slate-500 text-xs font-mono space-y-2">
          <Clock className="w-8 h-8 text-slate-600 mx-auto" />
          <p>No timeline events match the selected filters.</p>
          <p className="text-[11px] text-slate-600">Run the ForensiQ investigation to reconstruct the chronological event sequence.</p>
        </div>
      ) : (
        <div className="relative border-l-2 border-slate-800 ml-4 space-y-4 font-mono text-xs">
          {filteredEvents.map((evt, idx) => {
            const hasValidTime = isKnownTimestamp(evt.timestamp);
            const isAnomaly = evt.anomalies && evt.anomalies.length > 0;
            const isSelected = selectedEvent?.event_id === evt.event_id;

            return (
              <div key={idx} className="relative pl-6 space-y-2 group">
                {/* Event Marker */}
                <div
                  className={`absolute -left-[9px] top-2.5 w-4 h-4 rounded-full border-2 transition ${
                    isAnomaly
                      ? 'bg-amber-950 border-amber-400 group-hover:bg-amber-400'
                      : hasValidTime
                      ? 'bg-slate-900 border-cyan-400 group-hover:bg-cyan-400'
                      : 'bg-slate-900 border-slate-600 border-dashed'
                  }`}
                />

                <div
                  onClick={() => setSelectedEvent(evt)}
                  className={`bg-slate-950 border rounded-xl p-4 space-y-2 cursor-pointer transition ${
                    isSelected
                      ? 'border-cyan-500 shadow-md shadow-cyan-500/10'
                      : isAnomaly
                      ? 'border-amber-900/60 hover:border-amber-700'
                      : 'border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2 border-b border-slate-900 pb-2">
                    <div className="flex items-center space-x-2 flex-wrap gap-y-1">
                      <Clock className={`w-3.5 h-3.5 ${hasValidTime ? 'text-cyan-400' : 'text-slate-500'}`} />
                      {hasValidTime ? (
                        <span className="font-bold text-cyan-300">{evt.timestamp}</span>
                      ) : (
                        <span className="font-bold text-slate-500 italic bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                          Timestamp Unavailable / Unknown
                        </span>
                      )}

                      <span className="px-2 py-0.5 rounded text-[10px] bg-slate-900 text-slate-300 border border-slate-800">
                        {evt.event_type || 'EVENT'}
                      </span>

                      {isAnomaly && (
                        <span className="px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-800 flex items-center gap-1 font-bold">
                          <AlertTriangle className="w-3 h-3" />
                          {evt.anomalies.join(', ')}
                        </span>
                      )}
                    </div>

                    <div className="flex items-center space-x-2 shrink-0">
                      <span className="text-[10px] text-slate-400">Source:</span>
                      <span className="text-emerald-400 font-bold bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                        {evt.source_evidence}
                      </span>
                    </div>
                  </div>

                  <p className="text-slate-200 font-sans text-xs leading-relaxed font-medium">
                    {evt.description}
                  </p>

                  {evt.explanation && (
                    <div className="text-[11px] text-slate-400 bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/80 flex items-start space-x-2 font-sans">
                      <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                      <span>{evt.explanation}</span>
                    </div>
                  )}

                  {/* Badges for entities and confidence */}
                  <div className="flex items-center justify-between pt-1 text-[10px] text-slate-500">
                    <div className="flex items-center space-x-1 flex-wrap gap-1">
                      {evt.entities && evt.entities.map((ent, i) => (
                        <span key={i} className="px-1.5 py-0.5 bg-slate-900 text-cyan-300 rounded border border-slate-800">
                          {ent}
                        </span>
                      ))}
                      {evt.location && (
                        <span className="px-1.5 py-0.5 bg-rose-950/60 text-rose-300 rounded border border-rose-800 flex items-center gap-1">
                          <MapPin className="w-2.5 h-2.5" />
                          {evt.location}
                        </span>
                      )}
                    </div>

                    <span>Confidence: <strong className="text-slate-300">{evt.confidence ? `${(evt.confidence * 100).toFixed(0)}%` : '95%'}</strong></span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Selected Event Details Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-lg w-full p-6 space-y-4 font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center space-x-2">
                <Calendar className="w-4 h-4 text-cyan-400" />
                <h3 className="font-bold text-slate-100 text-sm">Forensic Timeline Event Details</h3>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <span className="text-[10px] text-slate-500 uppercase block">Event Description</span>
                <p className="font-sans text-sm text-slate-200 font-semibold mt-0.5">{selectedEvent.description}</p>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Timestamp</span>
                  <span className="text-cyan-300 font-bold">{selectedEvent.timestamp || 'Unknown / Unavailable'}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Source Tool</span>
                  <span className="text-slate-300 font-bold">{selectedEvent.source_tool || 'TimelineEngine'}</span>
                </div>
              </div>

              <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-1">
                <span className="text-[10px] text-slate-500 uppercase block">Evidence Artifact Provenance</span>
                <div className="flex items-center space-x-2 text-emerald-400 font-bold">
                  <FileText className="w-4 h-4 text-emerald-400" />
                  <span>{selectedEvent.source_evidence}</span>
                </div>
                <p className="text-[11px] text-slate-400 font-sans mt-1">{selectedEvent.explanation}</p>
              </div>

              {selectedEvent.anomalies && selectedEvent.anomalies.length > 0 && (
                <div className="bg-amber-950/60 border border-amber-800 p-3 rounded space-y-1 text-amber-300">
                  <span className="font-bold flex items-center gap-1 text-[11px]">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    Temporal Anomaly Detected
                  </span>
                  <p className="text-[11px] font-sans text-amber-200/90">{selectedEvent.anomalies.join(', ')}</p>
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setSelectedEvent(null)}
                className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
