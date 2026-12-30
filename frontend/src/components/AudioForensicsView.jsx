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
  History,
} from 'lucide-react';
import AudioTimeline from './audio/AudioTimeline';
import TranscriptViewer from './audio/TranscriptViewer';
import EventResultsPanel from './audio/EventResultsPanel';
import AudioCorrelationPanel from './audio/AudioCorrelationPanel';
import MultimodalAudioPanel from './audio/MultimodalAudioPanel';
import {
  SUPPORTED_LANGUAGE_OPTIONS,
  adaptAstResults,
  buildAnalysisFeedbackNotice,
  buildAudioReportFilename,
  formatAnalysisHistoryLabel,
  formatShortAnalysisId,
  resolveActiveAnalysisView,
} from '../utils/audioResultAdapter';
import {
  analyzeAudioEvidence,
  classifyAudioEvidence,
  diarizeAudioEvidence,
  fetchAudioAnalysisDetail,
  fetchAudioAnalysisHistory,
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
  const [history, setHistory] = useState([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyTotalPages, setHistoryTotalPages] = useState(1);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [selectedAnalysisId, setSelectedAnalysisId] = useState(null);
  const [selectedAnalysisDetail, setSelectedAnalysisDetail] = useState(null);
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
  const caseReqGenRef = useRef(0);
  const detailReqGenRef = useRef(0);
  const historyReqGenRef = useRef(0);
  const analysisDetailReqGenRef = useRef(0);

  useEffect(() => {
    fetchAudioModelsStatus().then(setModelsStatus).catch(() => {});
  }, []);

  useEffect(() => {
    caseReqGenRef.current += 1;
    detailReqGenRef.current += 1;
    historyReqGenRef.current += 1;
    analysisDetailReqGenRef.current += 1;
    setArtifacts([]);
    setSelectedId(null);
    setResults(null);
    setHistory([]);
    setHistoryTotal(0);
    setHistoryPage(1);
    setHistoryTotalPages(1);
    setHistoryLoading(false);
    setSelectedAnalysisId(null);
    setSelectedAnalysisDetail(null);
    setError(null);
    setNotice(null);
    setAudioUrl((prev) => {
      if (prev) URL.revokeObjectURL(prev);
      return null;
    });
    if (!activeCase?.id) {
      return;
    }
    loadArtifacts(activeCase.id, null, caseReqGenRef.current);
  }, [activeCase?.id]);

  useEffect(() => {
    historyReqGenRef.current += 1;
    analysisDetailReqGenRef.current += 1;
    setHistory([]);
    setHistoryTotal(0);
    setHistoryPage(1);
    setHistoryTotalPages(1);
    setSelectedAnalysisId(null);
    setSelectedAnalysisDetail(null);
    if (!selectedId) {
      setResults(null);
      setAudioUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });
      return;
    }
    detailReqGenRef.current += 1;
    loadArtifactDetails(selectedId, detailReqGenRef.current);
    loadAnalysisHistory(selectedId, historyReqGenRef.current);
    return () => {
      setAudioUrl((prev) => {
        if (prev) URL.revokeObjectURL(prev);
        return null;
      });
    };
  }, [selectedId]);

  const loadArtifacts = async (caseId, selectId = null, gen = caseReqGenRef.current) => {
    try {
      const list = await fetchCaseAudioArtifacts(caseId);
      if (gen !== caseReqGenRef.current) return;
      setArtifacts(list || []);
      const target = selectId || (list?.length ? list[0].evidence_id : null);
      if (target) setSelectedId(target);
    } catch (err) {
      if (gen !== caseReqGenRef.current) return;
      setError(err.message);
    }
  };

  const loadArtifactDetails = async (evidenceId, gen = detailReqGenRef.current) => {
    setError(null);
    try {
      const res = await fetchAudioResults(evidenceId);
      if (gen !== detailReqGenRef.current) return;
      setResults(res);
      if (res?.models_status) setModelsStatus(res.models_status);
      try {
        const blob = await fetchAudioStreamBlob(evidenceId);
        if (gen !== detailReqGenRef.current) return;
        const url = URL.createObjectURL(blob);
        setAudioUrl((prev) => {
          if (prev) URL.revokeObjectURL(prev);
          return url;
        });
      } catch {
        if (gen !== detailReqGenRef.current) return;
        setAudioUrl(null);
      }
    } catch (err) {
      if (gen !== detailReqGenRef.current) return;
      setError(err.message);
    }
  };

  const loadAnalysisHistory = async (evidenceId, gen = historyReqGenRef.current, page = 1, append = false) => {
    setHistoryLoading(true);
    try {
      const data = await fetchAudioAnalysisHistory(evidenceId, { page, limit: 20 });
      if (gen !== historyReqGenRef.current) return;
      const incoming = Array.isArray(data?.items) ? data.items : [];
      setHistory((prev) => {
        if (!append) return incoming;
        const seen = new Set(prev.map((item) => item.id));
        const merged = [...prev];
        for (const item of incoming) {
          if (!seen.has(item.id)) {
            seen.add(item.id);
            merged.push(item);
          }
        }
        return merged;
      });
      setHistoryTotal(typeof data?.total === 'number' ? data.total : 0);
      setHistoryPage(typeof data?.page === 'number' ? data.page : page);
      setHistoryTotalPages(typeof data?.total_pages === 'number' ? data.total_pages : 1);
    } catch {
      if (gen !== historyReqGenRef.current) return;
      if (!append) {
        setHistory([]);
        setHistoryTotal(0);
        setHistoryPage(1);
        setHistoryTotalPages(1);
      }
    } finally {
      if (gen === historyReqGenRef.current) setHistoryLoading(false);
    }
  };

  const handleLoadMoreHistory = () => {
    if (!selectedId || historyLoading || historyPage >= historyTotalPages) return;
    loadAnalysisHistory(selectedId, historyReqGenRef.current, historyPage + 1, true);
  };

  const handleSelectAnalysis = async (analysisId) => {
    analysisDetailReqGenRef.current += 1;
    const gen = analysisDetailReqGenRef.current;
    const latestId = results?.latest_analysis?.id || null;
    if (!analysisId || analysisId === latestId) {
      setSelectedAnalysisId(null);
      setSelectedAnalysisDetail(null);
      return;
    }
    setSelectedAnalysisId(analysisId);
    setError(null);
    try {
      const detail = await fetchAudioAnalysisDetail(analysisId);
      if (gen !== analysisDetailReqGenRef.current) return;
      if (detail?.evidence_id !== selectedId || detail?.case_id !== activeCase?.id) {
        setError('Selected historical analysis does not match the current evidence artifact.');
        setSelectedAnalysisId(null);
        setSelectedAnalysisDetail(null);
        return;
      }
      setSelectedAnalysisDetail(detail);
    } catch (err) {
      if (gen !== analysisDetailReqGenRef.current) return;
      setError(err.message);
      setSelectedAnalysisId(null);
      setSelectedAnalysisDetail(null);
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
      let opResult = null;
      if (mode === 'analyze') {
        opResult = await analyzeAudioEvidence({
          evidence_id: selectedId,
          run_asr: true,
          run_diarization: true,
          run_event_classification: true,
          run_correlation: true,
          language_hint: languageHint || null,
        });
      } else if (mode === 'transcribe') {
        opResult = await transcribeAudioEvidence(selectedId, languageHint || null);
      } else if (mode === 'diarize') {
        opResult = await diarizeAudioEvidence(selectedId);
      } else if (mode === 'classify') {
        opResult = await classifyAudioEvidence(selectedId);
      }
      await loadArtifactDetails(selectedId);
      historyReqGenRef.current += 1;
      analysisDetailReqGenRef.current += 1;
      setSelectedAnalysisId(null);
      setSelectedAnalysisDetail(null);
      await loadAnalysisHistory(selectedId, historyReqGenRef.current);
      if (activeCase?.id) await loadArtifacts(activeCase.id, selectedId);
      const feedback = buildAnalysisFeedbackNotice(mode, opResult);
      if (feedback.tone === 'error') {
        setError(feedback.message);
      } else {
        setNotice(feedback.message);
      }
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
      const exportAnalysisId = activeView.activeAnalysisId || null;
      const report = await fetchAudioReport(selectedId, exportAnalysisId);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = buildAudioReportFilename(selectedId, exportAnalysisId);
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

  const activeView = resolveActiveAnalysisView({
    results,
    selectedAnalysisId,
    selectedAnalysisDetail,
  });
  const analysis = activeView.analysis;
  const correlations = activeView.correlations;
  const isHistorical = activeView.isHistorical;
  const adaptedAst = adaptAstResults(analysis?.audio_events || [], analysis?.signal_metrics || {});
  const workerAnalysis = analysis?.signal_metrics?.audio_worker_analysis || null;
  const workerEntries = workerAnalysis?.workers || {};
  const featureFlagEnabled = Boolean(modelsStatus?.runtime?.feature_flag_enabled);
  const inferenceAvailable = Boolean(modelsStatus?.runtime?.inference_available);
  const actionDisabled = Boolean(busyAction) || !inferenceAvailable;
  const requestedSet = new Set(workerAnalysis?.requested_workers || []);
  const unrequestedSet = new Set(workerAnalysis?.unrequested_workers || []);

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

      {/* Model Runtime Status Banner (Truthful Subprocess Capability Reporting) */}
      {modelsStatus && (
        <div
          className={`p-3 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
            inferenceAvailable
              ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-200'
              : 'bg-amber-950/30 border-amber-800/60 text-amber-200'
          }`}
        >
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 shrink-0" />
            <span>
              <strong>Audio Inference:</strong>{' '}
              {inferenceAvailable
                ? 'Isolated subprocess workers enabled (CPU-only, offline).'
                : !featureFlagEnabled
                ? 'Subprocess integration disabled (AUDIO_SUBPROCESS_INTEGRATION_ENABLED=false). Upload, SHA-256 verification, playback & existing results remain active.'
                : 'Local ML runtimes or checkpoints unavailable — inference actions disabled (no silent remote fallback).'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[10px] font-mono">
            <span>
              Whisper: {modelsStatus.asr?.model_provenance === 'fine_tuned' ? 'fine-tuned' : modelsStatus.asr?.status || 'unavailable'}
              {modelsStatus.asr?.inference_available ? ' (ready)' : ' (off)'}
            </span>
            <span>
              Community-1: {modelsStatus.diarization?.model_provenance === 'pretrained' ? 'pretrained' : modelsStatus.diarization?.status || 'unavailable'}
              {modelsStatus.diarization?.inference_available ? ' (ready)' : ' (off)'}
            </span>
            <span>
              AST: {modelsStatus.event_classification?.model_provenance === 'fine_tuned' ? 'fine-tuned' : modelsStatus.event_classification?.status || 'unavailable'}
              {modelsStatus.event_classification?.inference_available ? ' (ready)' : ' (off)'}
            </span>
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

                  {/* Analysis Action Buttons (Selective Execution) */}
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={languageHint}
                      onChange={(e) => setLanguageHint(e.target.value)}
                      disabled={actionDisabled}
                      aria-label="Language hint"
                      className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200 disabled:opacity-50"
                    >
                      {SUPPORTED_LANGUAGE_OPTIONS.map((opt) => (
                        <option key={opt.value || 'auto'} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    <button
                      disabled={actionDisabled}
                      title={!inferenceAvailable ? 'Audio inference is disabled or unavailable.' : 'Run Whisper, Community-1, and AST sequentially'}
                      onClick={() => runPipelineAction('analyze')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-semibold text-xs"
                    >
                      <Play className="w-3 h-3" />
                      {busyAction === 'analyze' ? 'Running...' : 'Run Full Investigation'}
                    </button>
                    <button
                      disabled={actionDisabled}
                      onClick={() => runPipelineAction('transcribe')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'transcribe' ? 'Running...' : 'Transcribe Audio'}
                    </button>
                    <button
                      disabled={actionDisabled}
                      onClick={() => runPipelineAction('diarize')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'diarize' ? 'Running...' : 'Identify Speakers'}
                    </button>
                    <button
                      disabled={actionDisabled}
                      onClick={() => runPipelineAction('classify')}
                      className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed text-slate-200 border border-slate-700 text-[11px] font-mono"
                    >
                      {busyAction === 'classify' ? 'Running...' : 'Classify Acoustic Events'}
                    </button>
                  </div>
                </div>

                {busyAction && busyAction !== 'upload' && (
                  <div className="text-[11px] font-mono text-cyan-200 bg-cyan-950/30 border border-cyan-800/50 rounded px-2.5 py-1.5">
                    Processing request &lsquo;{busyAction}&rsquo; synchronously on CPU — progress percentage is unavailable until backend completion.
                  </div>
                )}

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
                  <details className="text-[11px] font-mono text-amber-200 bg-amber-950/20 border border-amber-800/40 rounded px-2.5 py-1.5">
                    <summary className="cursor-pointer select-none font-semibold">
                      Model Limitations &amp; Notes ({analysis.warnings.length})
                    </summary>
                    <div className="mt-1.5 space-y-1">
                      {analysis.warnings.map((w, i) => (
                        <div key={i} className="text-amber-300">
                          {w}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>

              {history.length > 0 && (
                <div className={`rounded-lg border p-3 text-xs font-mono space-y-2 ${isHistorical ? 'bg-amber-950/25 border-amber-700/60' : 'bg-slate-900 border-slate-800'}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-slate-200">
                      <History className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span className="font-semibold">Analysis History</span>
                      <span className="text-[10px] text-slate-400">
                        (Showing {history.length} of {historyTotal} persisted)
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        value={selectedAnalysisId || results?.latest_analysis?.id || ''}
                        onChange={(e) => handleSelectAnalysis(e.target.value)}
                        aria-label="Select persisted audio analysis"
                        disabled={historyLoading && history.length === 0}
                        className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200 max-w-md"
                      >
                        {history.map((item) => (
                          <option key={item.id} value={item.id}>
                            {formatAnalysisHistoryLabel(item)}
                          </option>
                        ))}
                      </select>
                      {historyPage < historyTotalPages && (
                        <button
                          onClick={handleLoadMoreHistory}
                          disabled={historyLoading}
                          className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-600 text-[10px] text-slate-200"
                        >
                          {historyLoading ? 'Loading...' : `Load More (${historyTotal - history.length})`}
                        </button>
                      )}
                      {isHistorical && (
                        <button
                          onClick={() => handleSelectAnalysis(null)}
                          className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600 text-[10px] text-cyan-300"
                        >
                          Back to Latest
                        </button>
                      )}
                    </div>
                  </div>
                  {isHistorical && (
                    <div className="space-y-1 text-[11px] text-amber-200">
                      <div>
                        Viewing historical analysis <span className="font-bold">#{formatShortAnalysisId(analysis?.id)}</span> ({analysis?.id}) — displaying only records persisted for this execution (not merged with the latest run). Export Report exports this selected analysis.
                      </div>
                      {analysis?.error_message && (
                        <div className="text-rose-300 bg-rose-950/40 border border-rose-800/50 rounded px-2 py-1">
                          Failure reason: {analysis.error_message}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Synchronized Interactive Timeline */}
              {analysis && (
                <AudioTimeline
                  durationSec={analysis.duration_sec || 0}
                  currentTime={currentTime}
                  speakerSegments={analysis.speaker_segments || []}
                  audioEvents={adaptedAst.timelineEvents}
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
                  ['multimodal', 'Multimodal Investigation'],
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

              {subTab === 'multimodal' && (
                <MultimodalAudioPanel
                  caseId={activeCase?.id}
                  evidenceId={selectedId}
                  analysisId={analysis?.id}
                  analysisStatus={analysis?.status}
                  onSeek={handleSeek}
                />
              )}

              {subTab === 'correlations' && (
                <AudioCorrelationPanel
                  correlations={correlations}
                  onCorrelationUpdated={(updated) => {
                    if (isHistorical) {
                      setSelectedAnalysisDetail((prev) =>
                        prev
                          ? {
                              ...prev,
                              correlations: (prev.correlations || []).map((c) =>
                                c.id === updated.id ? updated : c
                              ),
                            }
                          : prev
                      );
                    } else {
                      setResults((prev) =>
                        prev
                          ? {
                              ...prev,
                              correlations: (prev.correlations || []).map((c) =>
                                c.id === updated.id ? updated : c
                              ),
                            }
                          : prev
                      );
                    }
                  }}
                />
              )}

              {subTab === 'models' && (
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 space-y-3 text-xs font-mono">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded p-2.5">
                    <span>
                      Analysis ID: <span className="text-slate-200">{analysis?.id || 'N/A'}</span> · Records for evidence: <span className="text-slate-200">{results?.analyses_count ?? 0}</span>
                    </span>
                    <span>
                      Aggregate status: <span className="text-cyan-300">{analysis?.status || 'NOT_RUN'}</span> · Integrity verified: <span className={analysis?.sha256_verified ? 'text-emerald-300' : 'text-rose-300'}>{String(Boolean(analysis?.sha256_verified))}</span>
                    </span>
                  </div>
                  {analysis?.error_message && (
                    <div className="text-[11px] text-rose-300 bg-rose-950/40 border border-rose-800/60 rounded p-2.5">
                      <span className="font-bold">Persisted failure message:</span> {analysis.error_message}
                    </div>
                  )}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {[
                      {
                        key: 'whisper',
                        title: 'WHISPER ASR',
                        color: 'text-cyan-400',
                        model: analysis?.asr_model_name,
                        version: analysis?.asr_model_version,
                        status: analysis?.asr_status,
                        ms: analysis?.asr_execution_ms,
                      },
                      {
                        key: 'community1',
                        title: 'COMMUNITY-1 DIARIZATION',
                        color: 'text-emerald-400',
                        model: analysis?.diarization_model_name,
                        version: analysis?.diarization_model_version,
                        status: analysis?.diarization_status,
                        ms: analysis?.diarization_execution_ms,
                      },
                      {
                        key: 'ast',
                        title: 'AST ACOUSTIC EVENTS',
                        color: 'text-amber-400',
                        model: analysis?.event_model_name,
                        version: analysis?.event_model_version,
                        status: analysis?.event_status,
                        ms: analysis?.event_execution_ms,
                      },
                    ].map((card) => {
                      const wMeta = workerEntries[card.key];
                      const isUnreq = unrequestedSet.has(card.key);
                      const rt = wMeta?.resource_telemetry;
                      const persistedStatus = isUnreq
                        ? 'NOT_REQUESTED'
                        : (wMeta?.status || card.status || 'NOT_RUN');
                      const failureCode = wMeta?.failure_code || workerAnalysis?.failure_codes?.[card.key] || null;
                      return (
                        <div key={card.key} className="bg-slate-950 border border-slate-800 rounded p-3 space-y-1">
                          <div className={`${card.color} font-bold`}>{card.title}</div>
                          <div>Model: {card.model || 'Unavailable'}</div>
                          <div>Provenance: {wMeta?.model_provenance || 'Unavailable'}</div>
                          <div>Revision: {wMeta?.model_revision || card.version || 'Unavailable'}</div>
                          <div>Integrity: {wMeta?.checkpoint_integrity_status || 'Unavailable'}</div>
                          <div>Status: {persistedStatus}</div>
                          <div>Selection: {requestedSet.size ? (isUnreq ? 'Not requested' : 'Requested') : 'Unavailable'}</div>
                          <div>Latency: {wMeta?.execution_ms != null ? `${wMeta.execution_ms} ms` : card.ms != null ? `${card.ms} ms` : 'Unavailable'}</div>
                          {failureCode && (
                            <div className="text-rose-300">Failure code: {failureCode}</div>
                          )}
                          {wMeta?.failure_message && (
                            <div className="text-rose-300 text-[10px]">Reason: {wMeta.failure_message}</div>
                          )}
                          {rt && (
                            <div className="text-[10px] text-slate-400 pt-1 border-t border-slate-800">
                              RAM launch threshold: {(rt.min_required_ram_bytes / (1024 ** 3)).toFixed(1)} GiB · Launched: {String(rt.subprocess_launched)} · Wait: {rt.recovery_wait_ms} ms
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  <div className="text-[11px] text-slate-400 bg-slate-950 border border-slate-800 rounded p-3 space-y-1">
                    <div>{analysis?.disclaimer}</div>
                    <div>Speaker labels are anonymous and recording-local only; cross-recording speaker comparison is currently unavailable. Each component action creates a new AudioAnalysis record.</div>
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
