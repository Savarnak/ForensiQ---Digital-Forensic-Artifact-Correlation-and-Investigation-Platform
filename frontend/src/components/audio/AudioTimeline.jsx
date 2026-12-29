import React from 'react';
import { Clock, Users, Activity, Zap } from 'lucide-react';

const SPEAKER_COLORS = [
  'bg-cyan-500/70 border-cyan-300',
  'bg-emerald-500/70 border-emerald-300',
  'bg-amber-500/70 border-amber-300',
  'bg-violet-500/70 border-violet-300',
  'bg-rose-500/70 border-rose-300',
];

import {
  formatAudioTimestamp,
  formatUncalibratedScore,
  isFiniteNumber,
  readEventScore,
} from '../../utils/audioResultAdapter';

function formatTime(sec) {
  return formatAudioTimestamp(sec);
}

export default function AudioTimeline({
  durationSec = 0,
  currentTime = 0,
  speakerSegments = [],
  audioEvents = [],
  transientPeaks = [],
  onSeek,
}) {
  const total = Math.max(durationSec || 0, 1);
  const playheadPct = Math.min(100, Math.max(0, (currentTime / total) * 100));

  const speakers = Array.from(new Set(speakerSegments.map((s) => s.speaker)));
  const colorMap = Object.fromEntries(
    speakers.map((spk, idx) => [spk, SPEAKER_COLORS[idx % SPEAKER_COLORS.length]])
  );

  const handleBarClick = (e) => {
    if (!onSeek) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    onSeek(ratio * total);
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
          <Clock className="w-3.5 h-3.5 text-cyan-400" />
          Interactive Forensic Audio Timeline
        </h4>
        <span className="text-[11px] font-mono text-slate-400">
          {formatTime(currentTime)} / {formatTime(durationSec)}
        </span>
      </div>

      <div className="space-y-2.5 select-none">
        {/* Speaker Diarization Track */}
        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400">
            <Users className="w-3 h-3 text-emerald-400" />
            ANONYMOUS SPEAKERS ({speakers.length})
          </div>
          <div
            onClick={handleBarClick}
            className="relative h-7 bg-slate-950 border border-slate-800 rounded cursor-pointer overflow-hidden"
            title="Click to seek audio playback"
          >
            {speakerSegments.length === 0 && (
              <span className="absolute inset-0 flex items-center justify-center text-[10px] text-slate-600 font-mono">
                No diarization segments available
              </span>
            )}
            {speakerSegments.map((seg, i) => {
              const left = (seg.start_sec / total) * 100;
              const width = Math.max(1.2, ((seg.end_sec - seg.start_sec) / total) * 100);
              return (
                <div
                  key={`${seg.speaker}-${i}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSeek?.(seg.start_sec);
                  }}
                  style={{ left: `${left}%`, width: `${width}%` }}
                  className={`absolute top-1 bottom-1 rounded-sm border text-[9px] font-mono text-slate-950 font-bold flex items-center px-1 truncate ${
                    colorMap[seg.speaker] || SPEAKER_COLORS[0]
                  }`}
                  title={`${seg.speaker}: ${formatTime(seg.start_sec)}–${formatTime(seg.end_sec)}${seg.overlap ? ' (overlap)' : ''}`}
                >
                  {seg.speaker}
                </div>
              );
            })}
            <div
              style={{ left: `${playheadPct}%` }}
              className="absolute top-0 bottom-0 w-0.5 bg-white shadow pointer-events-none"
            />
          </div>
        </div>

        {/* Acoustic Events Track */}
        <div className="space-y-1">
          <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400">
            <Activity className="w-3 h-3 text-amber-400" />
            ACOUSTIC PATTERNS ({audioEvents.length})
          </div>
          <div
            onClick={handleBarClick}
            className="relative h-6 bg-slate-950 border border-slate-800 rounded cursor-pointer overflow-hidden"
          >
            {audioEvents.length === 0 && (
              <span className="absolute inset-0 flex items-center justify-center text-[10px] text-slate-600 font-mono">
                No acoustic pattern detections
              </span>
            )}
            {audioEvents.map((ev, i) => {
              if (!isFiniteNumber(ev.start_sec) || !isFiniteNumber(ev.end_sec) || ev.end_sec <= ev.start_sec) {
                return null;
              }
              const left = Math.min(100, Math.max(0, (ev.start_sec / total) * 100));
              const width = Math.max(1.5, Math.min(100 - left, ((ev.end_sec - ev.start_sec) / total) * 100));
              const score = readEventScore(ev);
              return (
                <div
                  key={`${ev.label}-${i}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSeek?.(ev.start_sec);
                  }}
                  style={{ left: `${left}%`, width: `${width}%` }}
                  className="absolute top-1 bottom-1 rounded-sm bg-amber-500/60 border border-amber-300 text-[9px] font-mono text-slate-950 px-1 truncate"
                  title={`${ev.display_label || ev.label} (score ${formatUncalibratedScore(score)}) @ ${formatAudioTimestamp(ev.start_sec, { showDecimals: true })}–${formatAudioTimestamp(ev.end_sec, { showDecimals: true })}`}
                >
                  {ev.label}
                </div>
              );
            })}
            <div
              style={{ left: `${playheadPct}%` }}
              className="absolute top-0 bottom-0 w-0.5 bg-white pointer-events-none"
            />
          </div>
        </div>

        {/* Transient Energy Peaks Track */}
        {transientPeaks.length > 0 && (
          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-[10px] font-mono text-slate-400">
              <Zap className="w-3 h-3 text-rose-400" />
              TRANSIENT SIGNAL PEAKS ({transientPeaks.length})
            </div>
            <div
              onClick={handleBarClick}
              className="relative h-5 bg-slate-950 border border-slate-800 rounded cursor-pointer overflow-hidden"
            >
              {transientPeaks.map((p, i) => {
                const left = (p.timestamp_sec / total) * 100;
                return (
                  <button
                    key={i}
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onSeek?.(p.timestamp_sec);
                    }}
                    style={{ left: `${left}%` }}
                    title={`Signal transient peak @ ${p.timestamp_sec}s (RMS=${p.frame_rms})`}
                    className="absolute top-0.5 bottom-0.5 w-1 bg-rose-400 hover:bg-rose-200 rounded-sm"
                  />
                );
              })}
              <div
                style={{ left: `${playheadPct}%` }}
                className="absolute top-0 bottom-0 w-0.5 bg-white pointer-events-none"
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
