import React, { useMemo, useState } from 'react';
import { FileText, Globe, Filter, Play } from 'lucide-react';

function fmt(sec) {
  if (sec == null) return '0:00';
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${String(s).padStart(2, '0')}`;
}

export default function TranscriptViewer({
  detectedLanguage,
  fullTranscript = '',
  segments = [],
  currentTime = 0,
  onSeek,
  asrStatus,
}) {
  const [speakerFilter, setSpeakerFilter] = useState('ALL');
  const [query, setQuery] = useState('');

  const speakers = useMemo(
    () => Array.from(new Set(segments.map((s) => s.speaker).filter(Boolean))),
    [segments]
  );

  const filtered = useMemo(() => {
    return segments.filter((seg) => {
      if (speakerFilter !== 'ALL' && seg.speaker !== speakerFilter) return false;
      if (query.trim() && !(seg.text || '').toLowerCase().includes(query.trim().toLowerCase())) return false;
      return true;
    });
  }, [segments, speakerFilter, query]);

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
          <FileText className="w-3.5 h-3.5 text-cyan-400" />
          Multilingual Transcript & Speaker Alignment
        </h4>
        <div className="flex items-center gap-2 text-[11px] font-mono">
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-cyan-300">
            <Globe className="w-3 h-3" />
            LANG: {(detectedLanguage || 'UNDETECTED').toUpperCase()}
          </span>
          <span className="px-2 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-300">
            STATUS: {asrStatus || 'NOT_RUN'}
          </span>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1 text-[10px] font-mono text-slate-400">
          <Filter className="w-3 h-3" />
          Speaker:
        </div>
        <button
          onClick={() => setSpeakerFilter('ALL')}
          className={`px-2 py-0.5 rounded text-[11px] font-mono border ${
            speakerFilter === 'ALL'
              ? 'bg-cyan-950 text-cyan-300 border-cyan-500/60'
              : 'bg-slate-950 text-slate-400 border-slate-800'
          }`}
        >
          ALL ({segments.length})
        </button>
        {speakers.map((spk) => (
          <button
            key={spk}
            onClick={() => setSpeakerFilter(spk)}
            className={`px-2 py-0.5 rounded text-[11px] font-mono border ${
              speakerFilter === spk
                ? 'bg-emerald-950 text-emerald-300 border-emerald-500/60'
                : 'bg-slate-950 text-slate-400 border-slate-800'
            }`}
          >
            {spk}
          </button>
        ))}
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search transcript..."
          className="ml-auto bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
        />
      </div>

      {/* Timestamped Segments */}
      {filtered.length > 0 ? (
        <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
          {filtered.map((seg, idx) => {
            const isActive = currentTime >= seg.start_sec && currentTime < seg.end_sec;
            return (
              <div
                key={idx}
                onClick={() => onSeek?.(seg.start_sec)}
                className={`p-3 rounded border cursor-pointer transition ${
                  isActive
                    ? 'bg-cyan-950/40 border-cyan-500/60'
                    : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between text-[10px] font-mono mb-1">
                  <div className="flex items-center gap-2">
                    <span className="inline-flex items-center gap-1 text-cyan-400 font-semibold">
                      <Play className="w-2.5 h-2.5" />
                      {fmt(seg.start_sec)} – {fmt(seg.end_sec)}
                    </span>
                    {seg.speaker && (
                      <span className="px-1.5 py-0.2 rounded bg-emerald-950/80 border border-emerald-700/60 text-emerald-300">
                        {seg.speaker}
                      </span>
                    )}
                    {seg.language && (
                      <span className="text-slate-500">[{seg.language}]</span>
                    )}
                  </div>
                  {seg.confidence != null && (
                    <span className="text-slate-400">
                      conf: {Math.round(seg.confidence * 100)}%
                    </span>
                  )}
                </div>
                <p className="text-sm text-slate-200 leading-relaxed select-text">{seg.text}</p>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="p-5 bg-slate-950 border border-dashed border-slate-800 rounded text-center text-xs text-slate-500">
          {fullTranscript
            ? fullTranscript
            : 'No transcript segments generated yet. Ensure a fine-tuned checkpoint or HuggingFace ASR runtime is installed, then run Analyze / Transcribe.'}
        </div>
      )}

      {fullTranscript && segments.length > 0 && (
        <details className="bg-slate-950 border border-slate-800 rounded p-3">
          <summary className="text-[11px] font-mono text-slate-400 cursor-pointer">
            View Full Continuous Transcript
          </summary>
          <p className="mt-2 text-xs text-slate-300 leading-relaxed select-text whitespace-pre-wrap">
            {fullTranscript}
          </p>
        </details>
      )}
    </div>
  );
}
