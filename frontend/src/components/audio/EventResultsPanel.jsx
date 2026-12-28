import React from 'react';
import { Activity, AlertTriangle, Waves } from 'lucide-react';

function fmt(sec) {
  if (sec == null) return '0:00';
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${String(s).padStart(2, '0')}`;
}

export default function EventResultsPanel({
  events = [],
  signalMetrics = {},
  eventStatus,
  onSeek,
}) {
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

      {/* Sound Event Detections */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <Activity className="w-3.5 h-3.5 text-amber-400" />
            Detected Acoustic Patterns ({events.length})
          </h4>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
            STATUS: {eventStatus || 'NOT_RUN'}
          </span>
        </div>

        <div className="flex items-start gap-2 text-[11px] bg-amber-950/30 border border-amber-800/50 text-amber-200 rounded p-2.5">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
          <span>
            Labels identify <strong>acoustic patterns only</strong> — never confirmed real-world causes.
            Independent forensic verification is required before citing ambiguous sounds.
          </span>
        </div>

        {events.length === 0 ? (
          <div className="p-4 bg-slate-950 border border-dashed border-slate-800 rounded text-center text-xs text-slate-500">
            No acoustic event detections available.
          </div>
        ) : (
          <div className="space-y-2">
            {events.map((ev, idx) => (
              <div
                key={idx}
                onClick={() => onSeek?.(ev.start_sec)}
                className="p-3 bg-slate-950 border border-slate-800 hover:border-amber-500/40 rounded cursor-pointer transition"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-amber-300">{ev.display_label || ev.label}</div>
                  <span className="text-[11px] font-mono text-slate-400">
                    {fmt(ev.start_sec)} – {fmt(ev.end_sec)}
                  </span>
                </div>
                <div className="mt-2 flex items-center gap-3">
                  <div className="flex-1 h-1.5 bg-slate-800 rounded overflow-hidden">
                    <div
                      style={{ width: `${Math.min(100, Math.round((ev.confidence || 0) * 100))}%` }}
                      className="h-full bg-amber-400"
                    />
                  </div>
                  <span className="text-[11px] font-mono text-slate-300 w-12 text-right">
                    {Math.round((ev.confidence || 0) * 100)}%
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
