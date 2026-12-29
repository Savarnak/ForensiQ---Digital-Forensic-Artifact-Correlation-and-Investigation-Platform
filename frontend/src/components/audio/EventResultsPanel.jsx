import React from 'react';
import { Activity, AlertTriangle, Waves, Layers } from 'lucide-react';
import {
  adaptAstResults,
  formatAudioTimestamp,
  formatUncalibratedScore,
  isFiniteNumber,
} from '../../utils/audioResultAdapter';

export default function EventResultsPanel({
  events = [],
  signalMetrics = {},
  eventStatus,
  onSeek,
}) {
  const { threshold, aggregateEvents, windows } = adaptAstResults(events, signalMetrics);

  return (
    <div className="space-y-4">
      {/* Signal Diagnostics (Genuine Measurements) */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2 mb-3">
          <Waves className="w-3.5 h-3.5 text-cyan-400" />
          Acoustic Signal Diagnostics
        </h4>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5 text-xs font-mono">
          {[
            ['RMS Level', signalMetrics.rms_dbfs != null ? `${signalMetrics.rms_dbfs} dBFS` : 'N/A'],
            ['Peak Level', signalMetrics.peak_dbfs != null ? `${signalMetrics.peak_dbfs} dBFS` : 'N/A'],
            ['Dynamic SNR Proxy', signalMetrics.estimated_dynamic_snr_db != null ? `${signalMetrics.estimated_dynamic_snr_db} dB` : 'N/A'],
            ['Silence Ratio', signalMetrics.silence_ratio != null ? `${Math.round(signalMetrics.silence_ratio * 100)}%` : 'N/A'],
            ['Clipping Ratio', signalMetrics.clipping_ratio != null ? `${(signalMetrics.clipping_ratio * 100).toFixed(2)}%` : 'N/A'],
          ].map(([lbl, val]) => (
            <div key={lbl} className="bg-slate-950 border border-slate-800 rounded p-2.5">
              <div className="text-[10px] text-slate-500">{lbl}</div>
              <div className="text-slate-100 font-semibold mt-0.5">{val}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Aggregate Acoustic Event Classifications */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Activity className="w-3.5 h-3.5 text-amber-400" />
            Recording-Level Acoustic Patterns ({aggregateEvents.length})
          </h4>
          <div className="flex items-center gap-2 text-[10px] font-mono">
            {threshold != null && (
              <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-400">
                THRESHOLD: {threshold}
              </span>
            )}
            <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
              STATUS: {eventStatus || 'NOT_RUN'}
            </span>
          </div>
        </div>

        <div className="flex items-start gap-2 text-[11px] bg-amber-950/30 border border-amber-800/50 text-amber-200 rounded p-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
          <span>
            Scores are <strong>uncalibrated model scores</strong> (not probabilities) over fixed analysis windows —
            never exact event onset/offset timestamps or proof of real-world causes.
            Human forensic verification is required.
          </span>
        </div>

        {aggregateEvents.length === 0 ? (
          <div className="p-4 bg-slate-950 border border-dashed border-slate-800 rounded text-center text-xs text-slate-500">
            No acoustic patterns exceeded the applied threshold.
          </div>
        ) : (
          <div className="space-y-2">
            {aggregateEvents.map((ev, idx) => {
              const hasRange = isFiniteNumber(ev.start_sec) && isFiniteNumber(ev.end_sec);
              const barPct = isFiniteNumber(ev.score) ? Math.min(100, Math.max(0, ev.score * 100)) : 0;
              return (
                <div
                  key={`${ev.label}-${idx}`}
                  onClick={() => hasRange && onSeek?.(ev.start_sec)}
                  className={`p-3 bg-slate-950 border border-slate-800 rounded transition ${
                    hasRange ? 'hover:border-amber-500/40 cursor-pointer' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-semibold text-amber-300">
                      {ev.display_label}
                      {ev.class_id != null && (
                        <span className="ml-2 text-[10px] font-mono text-slate-500">class {ev.class_id}</span>
                      )}
                    </div>
                    <span className="text-[11px] font-mono text-slate-400">
                      {hasRange
                        ? `${formatAudioTimestamp(ev.start_sec, { showDecimals: true })} – ${formatAudioTimestamp(ev.end_sec, { showDecimals: true })}`
                        : 'Recording aggregate'}
                    </span>
                  </div>
                  <div className="mt-2 flex items-center gap-3">
                    <div className="flex-1 h-1.5 bg-slate-800 rounded overflow-hidden">
                      <div style={{ width: `${barPct}%` }} className="h-full bg-amber-400" />
                    </div>
                    <span className="text-[11px] font-mono text-slate-300 w-24 text-right" title="Uncalibrated model score">
                      score {formatUncalibratedScore(ev.score)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Individual Analysis Windows */}
      {windows.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-2.5">
          <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            Analysis Windows ({windows.length})
          </h4>
          <div className="space-y-2">
            {windows.map((win) => {
              const canSeek = isFiniteNumber(win.start_sec);
              return (
                <div
                  key={win.window_index}
                  onClick={() => canSeek && onSeek?.(win.start_sec)}
                  className={`p-3 bg-slate-950 border border-slate-800 rounded space-y-1.5 text-xs font-mono ${
                    canSeek ? 'hover:border-cyan-500/40 cursor-pointer' : ''
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-cyan-300 font-semibold">
                      Window #{win.window_index}
                    </span>
                    <span className="text-slate-400">
                      {formatAudioTimestamp(win.start_sec, { showDecimals: true })} – {formatAudioTimestamp(win.end_sec, { showDecimals: true })}
                    </span>
                  </div>
                  {win.detected_events.length === 0 ? (
                    <div className="text-[11px] text-slate-500">
                      No classes ≥ threshold ({win.threshold ?? 'N/A'})
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {win.detected_events.map((det, di) => (
                        <span
                          key={`${det.label}-${di}`}
                          className="px-2 py-0.5 rounded bg-amber-950/40 border border-amber-700/50 text-amber-200 text-[11px]"
                        >
                          {det.label}: {formatUncalibratedScore(det.score)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
