import React, { useEffect, useRef, useState } from 'react';
import {
  Mic,
  Upload,
  ShieldCheck,
  ShieldAlert,
  Play,
  Download,
  RefreshCw,
  Cpu,
  AlertTriangle,
  FileAudio,
} from 'lucide-react';
import AudioTimeline from './audio/AudioTimeline';
import TranscriptViewer from './audio/TranscriptViewer';
import EventResultsPanel from './audio/EventResultsPanel';
import AudioCorrelationPanel from './audio/AudioCorrelationPanel';
import {
  analyzeAudioEvidence,
  classifyAudioEvidence,
  diarizeAudioEvidence,
  fetchAudioModelsStatus,
  fetchAudioReport,
  fetchAudioResults,
  fetchAudioStreamBlob,
  fetchCaseAudioArtifacts,
  transcribeAudioEvidence,
  uploadAudioEvidence,
} from '../services/api';

export default function AudioForensicsView({ activeCase }) {
  const [artifacts, setArtifacts] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [results, setResults] = useState(null);
  const [modelsStatus, setModelsStatus] = useState(null);
  const [audioUrl, setAudioUrl] = useState(null);
  const [currentTime, setCurrentTime] = useState(0);
  const [languageHint, setLanguageHint] = useState('');
  const [subTab, setSubTab] = useState('transcript');
  const [busyAction, setBusyAction] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const audioRef = useRef(null);
  const fileInputRef = useRef(null);

  useEffect(() => {
    fetchAudioModelsStatus().then(setModelsStatus).catch(() => {});
  }, []);

  useEffect(() => {
    if (!activeCase?.id) {
      setArtifacts([]);
      setSelectedId(null);
      setResults(null);
      return;
    }
    loadArtifacts(activeCase.id);
  }, [activeCase?.id]);

  useEffect(() => {
    if (!selectedId) {
      setResults(null);
      setAudioUrl(null);
      return;
    }
    loadArtifactDetails(selectedId);
    return () => {
      setAudioUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });
    };
  }, [selectedId]);

  const loadArtifacts = async (caseId, selectId = null) => {
    try {
      const list = await fetchCaseAudioArtifacts(caseId);
      setArtifacts(list || []);
      const target = selectId || (list?.length ? list[0].evidence_id : null);
      if (target) setSelectedId(target);
    } catch (err) {
      setError(err.message);
    }
  };

  const loadArtifactDetails = async (evidenceId) => {
    setError(null);
    try {
      const res = await fetchAudioResults(evidenceId);
      setResults(res);
      if (res?.models_status) setModelsStatus(res.models_status);
      try {
        const blob = await fetchAudioStreamBlob(evidenceId);
        const url = URL.createObjectURL(blob);
        setAudioUrl((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return url;
        });
      } catch {
        setAudioUrl(null);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !activeCase?.id) return;
    setBusyAction('upload');
    setError(null);
    setNotice(null);
    try {
      const uploaded = await uploadAudioEvidence(activeCase.id, file);
      setNotice(`Uploaded '${uploaded.file_name}' (SHA-256: ${uploaded.hash_sha256.slice(0, 16)}...)`);
      await loadArtifacts(activeCase.id, uploaded.evidence_id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const runPipelineAction = async (mode) => {
    if (!selectedId) return;
    setBusyAction(mode);
    setError(null);
    setNotice(null);
    try {
      if (mode === 'analyze') {
        await analyzeAudioEvidence({
          evidence_id: selectedId,
          run_asr: true,
          run_diarization: true,
          run_event_classification: true,
          run_correlation: true,
          language_hint: languageHint.trim() || null,
        });
      } else if (mode === 'transcribe') {
        await transcribeAudioEvidence(selectedId, languageHint.trim() || null);
      } else if (mode === 'diarize') {
        await diarizeAudioEvidence(selectedId);
      } else if (mode === 'classify') {
        await classifyAudioEvidence(selectedId);
      }
      await loadArtifactDetails(selectedId);
      if (activeCase?.id) await loadArtifacts(activeCase.id, selectedId);
      setNotice(`Completed '${mode}' workflow.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportReport = async () => {
    if (!selectedId) return;
    setError(null);
    try {
      const report = await fetchAudioReport(selectedId);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `forensiq_audio_report_${selectedId.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleSeek = (sec) => {
    if (!audioRef.current) return;
    audioRef.current.currentTime = sec;
    setCurrentTime(sec);
    audioRef.current.play().catch(() => {});
  };

  const analysis = results?.latest_analysis;
  const correlations = results?.correlations || [];
  const runtimeReady = Boolean(modelsStatus?.runtime?.torch && modelsStatus?.runtime?.transformers);

  if (!activeCase) {
    return (
      <div className="p-8 bg-slate-900 border border-slate-800 rounded-xl text-center text-slate-400 text-sm">
        Select an investigation case from the sidebar to access Audio Forensics.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header & Upload */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Mic className="w-5 h-5 text-cyan-400" />
            Multilingual AI Audio Forensics
          </h2>
          <p className="text-xs text-slate-400">
            Case <span className="font-mono text-cyan-300">{activeCase.case_number}</span> · SHA-256 verified audio ingestion, ASR, anonymous speaker diarization, acoustic pattern detection & evidence correlation.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".wav,.mp3,.flac,.ogg,.opus,.m4a,.aac,audio/*"
            onChange={handleUpload}
            className="hidden"
          />
          <button
            disabled={busyAction === 'upload'}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 transition"
          >
            <Upload className="w-4 h-4" />
            {busyAction === 'upload' ? 'Uploading...' : 'Upload Audio Evidence'}
          </button>
          {analysis && (
            <button
              onClick={handleExportReport}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-mono bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
            >
              <Download className="w-3.5 h-3.5" />
              Export Report
            </button>
          )}
        </div>
      </div>

      {/* Model Runtime Status Banner (Truthful Reporting) */}
      {modelsStatus && (
        <div
          className={`p-3 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
            runtimeReady
              ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-200'
              : 'bg-amber-950/30 border-amber-800/60 text-amber-200'
          }`}
        >
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 shrink-0" />
            <span>
              <strong>ML Runtime:</strong>{' '}
              {runtimeReady
                ? `Ready (${modelsStatus.runtime.device.toUpperCase()})`
                : 'Optional PyTorch/Transformers inference packages not installed — SHA-256 verification, WAV diagnostics, storage & correlation remain active.'}
            </span>
          </div>
          <div className="flex items-center gap-3 text-[10px] font-mono">
            <span>ASR: {modelsStatus.asr?.is_fine_tuned_checkpoint ? 'Fine-tuned checkpoint' : 'Base/Unloaded'}</span>
            <span>Diar: {modelsStatus.diarization?.pyannote_ready ? 'Pyannote' : modelsStatus.diarization?.speechbrain_ready ? 'ECAPA-TDNN' : 'Unavailable'}</span>
            <span>Events: {modelsStatus.event_classification?.is_fine_tuned_checkpoint ? 'Fine-tuned AST' : 'Base/Unloaded'}</span>
          </div>
        </div>
      )}

      {error && (
        <div className="p-3 bg-rose-950/50 border border-rose-700/60 rounded-lg text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="p-3 bg-cyan-950/40 border border-cyan-800/60 rounded-lg text-xs text-cyan-200">
          {notice}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Left: Audio Evidence List */}
        <div className="lg:col-span-3 bg-slate-900 border border-slate-800 rounded-xl p-3 space-y-2 h-fit">
          <div className="flex items-center justify-between px-1 pb-1 border-b border-slate-800">
            <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
              Case Audio Artifacts ({artifacts.length})
            </span>
            <button
              onClick={() => loadArtifacts(activeCase.id, selectedId)}
              className="text-slate-400 hover:text-cyan-400"
              title="Refresh audio list"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
          {artifacts.length === 0 ? (
            <div className="p-4 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded">
              No audio evidence uploaded yet.
            </div>
          ) : (
            artifacts.map((art) => {
              const active = art.evidence_id === selectedId;
              return (
                <button
                  key={art.evidence_id}
                  onClick={() => setSelectedId(art.evidence_id)}
                  className={`w-full text-left p-2.5 rounded-lg border transition space-y-1 ${
                    active
                      ? 'bg-slate-800 border-cyan-500/60'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center gap-1.5 text-xs font-medium text-slate-100 truncate">
                    <FileAudio className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span className="truncate">{art.file_name}</span>
                  </div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span>{art.latest_status}</span>
                    {art.audio_metadata?.duration_sec != null && (
                      <span>{art.audio_metadata.duration_sec}s</span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right: Active Audio Workspace */}
        <div className="lg:col-span-9 space-y-4 min-w-0">
          {!results ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500">
              Upload or select an audio evidence artifact to inspect integrity, run AI analysis, and view correlations.
            </div>
          ) : (
            <>
              {/* Metadata, Hash Integrity, Player & Controls */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <h3 className="text-sm font-bold text-slate-100 truncate">{results.file_name}</h3>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border ${
                          results.integrity_verified
                            ? 'bg-emerald-950/60 border-emerald-700/60 text-emerald-300'
                            : 'bg-rose-950/60 border-rose-700/60 text-rose-300'
                        }`}
                      >
                        {results.integrity_verified ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
                        {results.integrity_verified ? 'SHA-256 VERIFIED INTACT' : 'INTEGRITY ALERT'}
                      </span>
                      <span className="text-slate-400 truncate max-w-xs" title={results.hash_sha256}>
                        SHA-256: {results.hash_sha256?.slice(0, 24)}...
                      </span>
                      {analysis?.duration_sec != null && (
                        <span className="text-slate-400">
                          {analysis.duration_sec}s · {analysis.sample_rate} Hz · {analysis.channels} ch
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Analysis Action Buttons */}
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={languageHint}
                      onChange={(e) => setLanguageHint(e.target.value)}
                      placeholder="Lang hint (e.g. hi)"
                      className="w-28 bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200"
                    />
                    <button
                      disabled={Boolean(busyAction)}
                      onClick={() => runPipelineAction('analyze')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs"
                    >
                      <Play className="w-3 h-3" />
                      {busyAction === 'analyze' ? 'Analyzing...' : 'Run Full Analysis'}
                    </button>
                    <button
                      disabled={Boolean(busyAction)}
                      onClick={() => runPipelineAction('transcribe')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'transcribe' ? '...' : 'ASR'}
                    </button>
                    <button
                      disabled={Boolean(busyAction)}
                      onClick={() => runPipelineAction('diarize')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'diarize' ? '...' : 'Diarize'}
                    </button>
                    <button
                      disabled={Boolean(busyAction)}
                      onClick={() => runPipelineAction('classify')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'classify' ? '...' : 'Events'}
                    </button>
                  </div>
                </div>

                {audioUrl && (
                  <audio
                    ref={audioRef}
                    src={audioUrl}
                    controls
                    onTimeUpdate={(e) => setCurrentTime(e.currentTarget.currentTime)}
                    className="w-full h-9 mt-2"
                  />
                )}

                {analysis?.warnings?.length > 0 && (
                  <div className="space-y-1">
                    {analysis.warnings.map((w, i) => (
                      <div key={i} className="text-[11px] font-mono text-amber-300 bg-amber-950/30 border border-amber-800/40 rounded px-2.5 py-1">
                        {w}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Synchronized Interactive Timeline */}
              {analysis && (
                <AudioTimeline
                  durationSec={analysis.duration_sec || 0}
                  currentTime={currentTime}
                  speakerSegments={analysis.speaker_segments || []}
                  audioEvents={analysis.audio_events || []}
                  transientPeaks={analysis.signal_metrics?.transient_peaks || []}
                  onSeek={handleSeek}
                />
              )}

              {/* Sub-Navigation Tabs */}
              <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2">
                {[
                  ['transcript', 'Transcript & Speakers'],
                  ['events', 'Events & Signal Diagnostics'],
                  ['correlations', `Correlations (${correlations.length})`],
                  ['models', 'Model & Execution Info'],
                ].map(([id, label]) => (
                  <button
                    key={id}
                    onClick={() => setSubTab(id)}
                    className={`px-3 py-1.5 rounded text-xs font-mono border transition ${
                      subTab === id
                        ? 'bg-slate-800 text-cyan-300 border-cyan-500/50'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {subTab === 'transcript' && (
                <TranscriptViewer
                  detectedLanguage={analysis?.detected_language}
                  fullTranscript={analysis?.full_transcript}
                  segments={analysis?.transcript_segments || []}
                  currentTime={currentTime}
                  onSeek={handleSeek}
                  asrStatus={analysis?.asr_status}
                />
              )}

              {subTab === 'events' && (
                <EventResultsPanel
                  events={analysis?.audio_events || []}
                  signalMetrics={analysis?.signal_metrics || {}}
                  eventStatus={analysis?.event_status}
                  onSeek={handleSeek}
                />
              )}

              {subTab === 'correlations' && (
                <AudioCorrelationPanel
                  correlations={correlations}
                  onCorrelationUpdated={(updated) =>
                    setResults((prev) =>
                      prev
                        ? {
                            ...prev,
                            correlations: (prev.correlations || []).map((c) =>
                              c.id === updated.id ? updated : c
                            ),
                          }
                        : prev
                    )
                  }
                />
              )}

              {subTab === 'models' && (
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs font-mono">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    <div className="bg-slate-950 border border-slate-800 rounded p-3 space-y-1">
                      <div className="text-cyan-400 font-bold">ASR COMPONENT</div>
                      <div>Model: {analysis?.asr_model_name || modelsStatus?.asr?.base_model || 'N/A'}</div>
                      <div>Version: {analysis?.asr_model_version || 'N/A'}</div>
                      <div>Status: {analysis?.asr_status || 'NOT_RUN'}</div>
                      <div>Latency: {analysis?.asr_execution_ms != null ? `${analysis.asr_execution_ms} ms` : 'N/A'}</div>
                    </div>
                    <div className="bg-slate-950 border border-slate-800 rounded p-3 space-y-1">
                      <div className="text-emerald-400 font-bold">DIARIZATION</div>
                      <div>Model: {analysis?.diarization_model_name || modelsStatus?.diarization?.model_id || 'N/A'}</div>
                      <div>Version: {analysis?.diarization_model_version || 'N/A'}</div>
                      <div>Status: {analysis?.diarization_status || 'NOT_RUN'}</div>
                      <div>Latency: {analysis?.diarization_execution_ms != null ? `${analysis.diarization_execution_ms} ms` : 'N/A'}</div>
                    </div>
                    <div className="bg-slate-950 border border-slate-800 rounded p-3 space-y-1">
                      <div className="text-amber-400 font-bold">EVENT DETECTION</div>
                      <div>Model: {analysis?.event_model_name || modelsStatus?.event_classification?.base_model || 'N/A'}</div>
                      <div>Version: {analysis?.event_model_version || 'N/A'}</div>
                      <div>Status: {analysis?.event_status || 'NOT_RUN'}</div>
                      <div>Latency: {analysis?.event_execution_ms != null ? `${analysis.event_execution_ms} ms` : 'N/A'}</div>
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded p-3">
                    {analysis?.disclaimer}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
