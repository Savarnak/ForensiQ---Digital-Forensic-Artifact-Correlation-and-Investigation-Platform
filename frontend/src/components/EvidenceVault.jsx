import React, { useState, useEffect, useMemo } from 'react';
import {
  Database,
  Search,
  CheckCircle2,
  Copy,
  Check,
  FileText,
  FileCode,
  Shield,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  ChevronDown,
  X,
  FileSearch,
  AlertTriangle,
  RotateCw,
  FolderOpen
} from 'lucide-react';
import { getEvidenceFriendlyInfo } from '../utils/evidenceExplanations';
import { buildArtifactFivePointSummary } from '../utils/investigationExplainer';
import { VISUAL_EVIDENCE_GROUPS, classifyEvidenceToVisualGroup } from '../utils/visualIntelligence';
import { resolveCanonicalEvidence } from '../utils/canonicalEvidenceResolver';

export default function EvidenceVault({
  evidenceList = [],
  activeCase,
  isLoading = false,
  error = null,
  onRetry,
  isTechnicalView = false,
  onToggleTechnicalView,
  focusedEvidenceRef = null,
  onClearFocusedEvidence,
  initialVisualGroup = 'ALL',
  onClearInitialVisualGroup
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [visualGroupFilter, setVisualGroupFilter] = useState(initialVisualGroup || 'ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selectedItem, setSelectedItem] = useState(null);
  const [copiedHash, setCopiedHash] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(isTechnicalView);
  const pageSize = 15;

  // Reset filters & selection whenever active case changes
  useEffect(() => {
    setSelectedItem(null);
    setVisualGroupFilter('ALL');
    setCategoryFilter('ALL');
    setStatusFilter('ALL');
    setSearchTerm('');
    setCurrentPage(1);
  }, [activeCase?.id]);

  // Apply clickable visual group filter passed from Overview
  useEffect(() => {
    if (initialVisualGroup && initialVisualGroup !== 'ALL') {
      setVisualGroupFilter(initialVisualGroup);
      setCategoryFilter('ALL');
      setStatusFilter('ALL');
      setSearchTerm('');
      setCurrentPage(1);
      if (onClearInitialVisualGroup) onClearInitialVisualGroup();
    }
  }, [initialVisualGroup, onClearInitialVisualGroup]);

  // Keep technical detail view in sync with global Simplified/Expert View toggle
  useEffect(() => {
    setShowTechnicalDetails(isTechnicalView);
  }, [isTechnicalView]);

  // Augment each evidence item with human-readable explanations & status
  const enrichedEvidenceList = useMemo(() => {
    return evidenceList.map((ev) => {
      const friendly = getEvidenceFriendlyInfo(ev.file_name, ev);
      const st = friendly.evidenceStatus || { status: 'PARSED', label: 'Verified', isContentBlocked: false, reason: 'SHA-256 verified.' };
      const fivePoint = buildArtifactFivePointSummary(ev, friendly);
      return {
        ...ev,
        friendlyTitle: friendly.displayName,
        friendlyCategory: friendly.category,
        friendlyDescription: friendly.shortDescription,
        friendlyWhatItContains: friendly.whatItContains,
        friendlyObservations: friendly.aiObservations,
        friendlyTechContext: friendly.technicalContext,
        evidenceStatus: st,
        fivePoint,
        visualGroup: classifyEvidenceToVisualGroup(ev),
      };
    });
  }, [evidenceList]);

  // Auto-open clicked evidence reference navigated from Leads, Anomalies, Timeline, or Story
  useEffect(() => {
    if (!focusedEvidenceRef || enrichedEvidenceList.length === 0) return;
    const canonical = resolveCanonicalEvidence(focusedEvidenceRef, enrichedEvidenceList, activeCase?.id || null);
    const key = String(focusedEvidenceRef).trim().toLowerCase();
    const match = canonical?.evidence || enrichedEvidenceList.find((ev) => {
      if (String(ev.id || '').toLowerCase() === key) return true;
      if (String(ev.file_name || '').toLowerCase() === key) return true;
      if (String(ev.extracted_metadata?.relative_path || '').toLowerCase() === key) return true;
      return false;
    });
    if (match) {
      setVisualGroupFilter('ALL');
      setCategoryFilter('ALL');
      setStatusFilter('ALL');
      setSearchTerm(match.file_name || '');
      setCurrentPage(1);
      setSelectedItem(match);
      if (onClearFocusedEvidence) onClearFocusedEvidence();
    }
  }, [focusedEvidenceRef, enrichedEvidenceList, onClearFocusedEvidence]);

  // Extract distinct friendly categories & statuses
  const categories = useMemo(() => {
    const set = new Set(enrichedEvidenceList.map((e) => e.friendlyCategory).filter(Boolean));
    return ['ALL', ...Array.from(set).sort()];
  }, [enrichedEvidenceList]);

  const statuses = useMemo(() => {
    const set = new Set(enrichedEvidenceList.map((e) => e.evidenceStatus?.status).filter(Boolean));
    return ['ALL', ...Array.from(set).sort()];
  }, [enrichedEvidenceList]);

  // Client-side filtering & search
  const filteredList = useMemo(() => {
    const q = searchTerm.toLowerCase();
    return enrichedEvidenceList.filter((ev) => {
      const matchSearch =
        !q ||
        ev.friendlyTitle?.toLowerCase().includes(q) ||
        ev.file_name?.toLowerCase().includes(q) ||
        ev.friendlyDescription?.toLowerCase().includes(q) ||
        ev.fivePoint?.whatIsIt?.toLowerCase().includes(q) ||
        ev.friendlyTechContext?.toLowerCase().includes(q) ||
        ev.hash_sha256?.toLowerCase().includes(q);

      const matchVisualGroup = visualGroupFilter === 'ALL' || ev.visualGroup === visualGroupFilter;
      const matchCategory = categoryFilter === 'ALL' || ev.friendlyCategory === categoryFilter;
      const matchStatus = statusFilter === 'ALL' || ev.evidenceStatus?.status === statusFilter;
      return matchSearch && matchVisualGroup && matchCategory && matchStatus;
    });
  }, [enrichedEvidenceList, searchTerm, visualGroupFilter, categoryFilter, statusFilter]);

  const statusBadgeClass = (status) => {
    switch (status) {
      case 'PARSED':
        return 'text-emerald-400 bg-emerald-950/70 border-emerald-800/60';
      case 'PARSED_WITH_WARNINGS':
      case 'PARTIAL':
        return 'text-amber-400 bg-amber-950/70 border-amber-800/60';
      case 'QUARANTINED':
        return 'text-rose-400 bg-rose-950/70 border-rose-800/60';
      case 'RESTRICTED_LOCAL_ONLY':
        return 'text-rose-300 bg-rose-950/60 border-rose-800';
      case 'DEFERRED_MULTIMODAL':
        return 'text-purple-300 bg-purple-950/70 border-purple-800/60';
      default:
        return 'text-slate-300 bg-slate-900 border-slate-700';
    }
  };

  const totalPages = Math.ceil(filteredList.length / pageSize) || 1;
  const safePage = Math.min(currentPage, totalPages);
  const paginatedItems = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredList.slice(start, start + pageSize);
  }, [filteredList, safePage, pageSize]);

  const handleCopyHash = (hash) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(true);
    setTimeout(() => setCopiedHash(false), 2000);
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === '0' || bytes === 0) return '0 B';
    const num = parseInt(bytes, 10);
    if (isNaN(num)) return bytes;
    if (num < 1024) return `${num} B`;
    if (num < 1048576) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / 1048576).toFixed(1)} MB`;
  };

  if (!activeCase?.id) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center text-slate-500 font-mono text-xs space-y-3 max-w-2xl mx-auto my-12">
        <FolderOpen className="w-10 h-10 text-slate-600 mx-auto" />
        <h3 className="font-bold text-slate-300 text-sm">NO CASE SELECTED</h3>
        <p className="text-slate-400 font-sans text-xs">
          Please select an active forensic case from the sidebar to inspect evidence explanations.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4 max-w-7xl mx-auto flex flex-col h-[calc(100vh-8.5rem)]">
      {/* 1. Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 p-3.5 rounded-xl shadow-sm shrink-0">
        <div className="flex items-center space-x-3">
          <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800/80 text-cyan-400">
            <Database className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center space-x-2 flex-wrap gap-y-1">
              <h2 className="text-sm font-bold text-slate-100 font-sans tracking-wide">
                Forensic Evidence Explainer &amp; Vault
              </h2>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
                {isTechnicalView ? 'EXPERT MODE' : 'SIMPLIFIED MODE'}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-sans">
              {enrichedEvidenceList.length} cataloged artifact(s) with plain-English explanations &amp; limitations • Case: {activeCase?.case_number}
            </p>
          </div>
        </div>

        {/* Search & Filter Controls */}
        <div className="flex items-center gap-2 flex-wrap">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search evidence meaning or file..."
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              className="bg-slate-950 border border-slate-800 rounded pl-8 pr-3 py-1.5 text-xs text-slate-200 font-sans placeholder-slate-600 focus:outline-none focus:border-cyan-500 w-52 sm:w-64"
            />
          </div>

          <select
            aria-label="Filter by visual evidence group"
            value={visualGroupFilter}
            onChange={(e) => {
              setVisualGroupFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-200 font-sans focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Types</option>
            {VISUAL_EVIDENCE_GROUPS.map((g) => (
              <option key={g.id} value={g.id}>
                {g.label}
              </option>
            ))}
          </select>

          <select
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500 max-w-[200px]"
          >
            {categories.map((c) => (
              <option key={c} value={c}>
                {c === 'ALL' ? 'All Forensic Categories' : c}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by availability status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
          >
            {statuses.map((s) => (
              <option key={s} value={s}>
                {s === 'ALL' ? 'All Availability Statuses' : s.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Error Banner */}
      {error && (
        <div className="bg-rose-950/80 border border-rose-800 rounded-xl p-3.5 flex items-center justify-between text-rose-300 text-xs font-mono shrink-0">
          <div className="flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{error}</span>
          </div>
          {onRetry && (
            <button
              onClick={onRetry}
              className="flex items-center space-x-1 px-2.5 py-1 bg-rose-900/60 hover:bg-rose-900 text-rose-200 rounded border border-rose-700 text-[11px]"
            >
              <RotateCw className="w-3 h-3" />
              <span>Retry</span>
            </button>
          )}
        </div>
      )}

      {/* 2. Main Content Split View (Table + Detail Drawer) */}
      <div className="flex-1 flex flex-col xl:flex-row gap-4 min-h-0 min-w-0 overflow-hidden">
        {/* Evidence Table Container */}
        <div className="flex-1 min-w-0 bg-slate-900 border border-slate-800 rounded-xl flex flex-col overflow-hidden shadow-sm">
          <div className="flex-1 overflow-auto">
            <table className="w-full text-left text-xs font-sans">
              <thead className="bg-slate-950/90 sticky top-0 border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400 z-10 select-none">
                <tr>
                  <th className="py-2.5 px-4 font-semibold">Evidence Name &amp; Plain-English Meaning</th>
                  <th className="py-2.5 px-3 font-semibold">Category</th>
                  <th className="py-2.5 px-3 font-semibold">Size</th>
                  <th className="py-2.5 px-3 font-semibold">Status</th>
                  <th className="py-2.5 px-3 font-semibold text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {isLoading ? (
                  <tr>
                    <td colSpan={5} className="py-16 text-center text-slate-400 font-mono text-xs">
                      <div className="flex flex-col items-center justify-center space-y-2">
                        <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
                        <span>RETRIEVING CASE FORENSIC ARTIFACTS...</span>
                      </div>
                    </td>
                  </tr>
                ) : paginatedItems.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-16 text-center text-slate-400 font-sans">
                      <div className="flex flex-col items-center justify-center space-y-2 max-w-md mx-auto">
                        <Database className="w-8 h-8 text-slate-600" />
                        <span className="font-bold text-slate-300 text-xs">No Evidence Files Available</span>
                        <p className="text-[11px] text-slate-500 leading-relaxed">
                          {searchTerm || categoryFilter !== 'ALL' || statusFilter !== 'ALL'
                            ? 'No evidence artifacts match your search query or selected filters.'
                            : 'No forensic artifacts have been ingested into this investigation yet.'}
                        </p>
                      </div>
                    </td>
                  </tr>
                ) : (
                  paginatedItems.map((ev) => {
                    const isSelected = selectedItem?.id === ev.id;
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedItem(ev)}
                        className={`hover:bg-slate-800/60 cursor-pointer transition-colors ${
                          isSelected ? 'bg-cyan-950/40 border-l-2 border-cyan-400' : ''
                        }`}
                      >
                        <td className="py-2.5 px-4">
                          <div className="flex flex-col space-y-0.5">
                            <div className="font-bold text-slate-100 flex items-center gap-2 flex-wrap">
                              {ev.file_type === 'LOG' ? (
                                <FileCode className="w-4 h-4 text-amber-400 shrink-0" />
                              ) : (
                                <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
                              )}
                              <span>{ev.friendlyTitle}</span>
                              {isTechnicalView && (
                                <span className="text-[10px] font-mono text-slate-500">
                                  ({ev.file_name})
                                </span>
                              )}
                            </div>
                            <p className="text-[11px] text-slate-400 font-sans line-clamp-1">
                              {ev.fivePoint.whatIsIt}
                            </p>
                          </div>
                        </td>
                        <td className="py-2.5 px-3 text-slate-400">
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-950 border border-slate-800 text-cyan-300">
                            {ev.friendlyCategory}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-400 font-mono text-[11px] whitespace-nowrap">
                          {formatBytes(ev.file_size_bytes)}
                        </td>
                        <td className="py-2.5 px-3">
                          <span
                            title={ev.evidenceStatus?.reason}
                            className={`inline-flex items-center gap-1 text-[10px] font-bold font-mono border px-1.5 py-0.5 rounded whitespace-nowrap ${statusBadgeClass(ev.evidenceStatus?.status)}`}
                          >
                            {ev.evidenceStatus?.isContentBlocked ? (
                              <AlertTriangle className="w-3 h-3 shrink-0" />
                            ) : (
                              <CheckCircle2 className="w-3 h-3 shrink-0" />
                            )}
                            {ev.evidenceStatus?.label || 'VERIFIED'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedItem(ev);
                            }}
                            className={`text-[11px] font-mono px-2.5 py-1 rounded border ${
                              ev.evidenceStatus?.isContentBlocked
                                ? 'text-slate-300 border-slate-700 bg-slate-900'
                                : 'text-cyan-400 hover:text-cyan-300 border-cyan-900 bg-cyan-950/40'
                            }`}
                          >
                            {ev.evidenceStatus?.isContentBlocked ? 'Metadata' : 'Explain'}
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Table Footer Pagination */}
          <div className="bg-slate-950 px-4 py-2 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400 shrink-0">
            <div>
              Showing {filteredList.length === 0 ? 0 : (safePage - 1) * pageSize + 1} to{' '}
              {Math.min(safePage * pageSize, filteredList.length)} of {filteredList.length} evidence artifacts
            </div>
            <div className="flex items-center space-x-1.5">
              <button
                disabled={safePage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="px-2 text-slate-300 font-semibold">
                {safePage} / {totalPages}
              </span>
              <button
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-300 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* Evidence Detail Panel (5-Point Explainer Drawer) */}
        {selectedItem && (
          <div className="w-full xl:w-[440px] max-h-[50vh] xl:max-h-full bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col space-y-4 shrink-0 shadow-xl overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <div className="flex items-center space-x-2">
                <FileSearch className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-bold text-slate-100 font-sans uppercase tracking-wider">
                  5-Point Evidence Explainer
                </h3>
              </div>
              <button
                onClick={() => setSelectedItem(null)}
                className="text-slate-400 hover:text-slate-200 p-1"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs font-sans">
              {/* Human-Readable Header */}
              <div className="space-y-1">
                <span className="text-slate-500 block text-[10px] font-mono uppercase">Artifact</span>
                <div className="text-slate-100 font-bold text-sm bg-slate-950 p-2.5 rounded border border-slate-800 break-words">
                  {selectedItem.friendlyTitle}
                  <div className="text-[10px] font-mono text-slate-400 font-normal mt-0.5 break-all">
                    {selectedItem.extracted_metadata?.relative_path || selectedItem.file_name}
                  </div>
                </div>
              </div>

              {/* Safe Metadata-Only / Quarantine Notice */}
              {selectedItem.evidenceStatus?.isContentBlocked && (
                <div className="bg-amber-950/40 border border-amber-800/70 p-2.5 rounded text-[11px] text-amber-200 space-y-1.5">
                  <div className="font-mono font-bold text-[10px] uppercase flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-amber-400" />
                    Content Retrieval Disabled — {selectedItem.evidenceStatus.label}
                  </div>
                  <p className="text-amber-200/80 leading-relaxed">{selectedItem.evidenceStatus.reason}</p>
                  <button
                    type="button"
                    disabled
                    aria-disabled="true"
                    title={selectedItem.evidenceStatus.reason}
                    className="px-2.5 py-1 rounded text-[10px] font-mono bg-slate-900 text-slate-500 border border-slate-700 cursor-not-allowed"
                  >
                    Raw Download Unavailable
                  </button>
                </div>
              )}

              {/* 1. What is this artifact? */}
              <div className="space-y-1">
                <span className="text-cyan-400 block text-[10px] font-mono uppercase font-bold">
                  1. What Is This Artifact?
                </span>
                <p className="text-slate-200 text-[11px] leading-relaxed bg-slate-950/80 p-2.5 rounded border border-slate-800/80">
                  {selectedItem.fivePoint.whatIsIt}
                </p>
              </div>

              {/* 2. What information does it generally contain? */}
              <div className="space-y-1">
                <span className="text-slate-300 block text-[10px] font-mono uppercase font-bold">
                  2. What Information Does This Type Hold? (General)
                </span>
                <p className="text-slate-300 text-[11px] leading-relaxed bg-slate-950/80 p-2.5 rounded border border-slate-800/80">
                  {selectedItem.fivePoint.whatItContains}
                </p>
              </div>

              {/* 3. What did ForensiQ actually extract from THIS record? */}
              <div className="space-y-1">
                <span className="text-emerald-400 block text-[10px] font-mono uppercase font-bold">
                  3. What Did ForensiQ Extract From This File? (Actual Record)
                </span>
                <p className="text-slate-200 text-[11px] leading-relaxed bg-emerald-950/20 p-2.5 rounded border border-emerald-900/50">
                  {selectedItem.fivePoint.whatForensiqExtracted}
                </p>
              </div>

              {/* 4. Why might it be relevant? */}
              <div className="space-y-1">
                <span className="text-indigo-300 block text-[10px] font-mono uppercase font-bold">
                  4. Why Might It Be Relevant?
                </span>
                <p className="text-slate-300 text-[11px] leading-relaxed bg-slate-950/80 p-2.5 rounded border border-slate-800/80">
                  {selectedItem.fivePoint.whyRelevant}
                </p>
              </div>

              {/* 5. Limitations */}
              <div className="space-y-1">
                <span className="text-amber-300 block text-[10px] font-mono uppercase font-bold">
                  5. Limitations &amp; What It Does NOT Prove
                </span>
                <ul className="list-disc list-inside text-slate-300 text-[11px] leading-relaxed bg-amber-950/20 p-2.5 rounded border border-amber-900/40 space-y-1">
                  {selectedItem.fivePoint.limitations.map((lim, i) => (
                    <li key={i}>{lim}</li>
                  ))}
                </ul>
              </div>

              {/* Detailed Observations (when curated observations exist, e.g. Case 003) */}
              {selectedItem.friendlyObservations && selectedItem.friendlyObservations.length > 0 && (
                <div className="space-y-2 pt-1">
                  <span className="text-emerald-400 block text-[10px] font-mono uppercase font-bold">
                    Documented Observations ({selectedItem.friendlyObservations.length})
                  </span>
                  <div className="space-y-2">
                    {selectedItem.friendlyObservations.map((obs, idx) => (
                      <div
                        key={idx}
                        className="bg-slate-950 p-2.5 rounded border border-slate-800/80 space-y-1 text-[11px]"
                      >
                        <div className="font-bold text-slate-200">{obs.title}</div>
                        {obs.timestamp && (
                          <div className="text-[10px] font-mono text-cyan-400">{obs.timestamp}</div>
                        )}
                        <p className="text-slate-400 leading-relaxed">{obs.detail}</p>
                        <div className="text-amber-400/90 text-[10px] pt-0.5">
                          <strong>Significance:</strong> {obs.significance}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Collapsible Technical Details (Auto-expanded in Expert View) */}
              <div className="pt-2 border-t border-slate-800/80 space-y-2">
                <button
                  onClick={() => setShowTechnicalDetails(!showTechnicalDetails)}
                  className="w-full flex items-center justify-between text-[11px] font-mono text-slate-400 hover:text-slate-200 bg-slate-950 p-2 rounded border border-slate-800"
                >
                  <span>{showTechnicalDetails ? 'HIDE FORENSIC EXPERT DETAILS' : 'SHOW FORENSIC EXPERT DETAILS'}</span>
                  {showTechnicalDetails ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </button>

                {showTechnicalDetails && (
                  <div className="bg-slate-950 p-3 rounded border border-slate-800 space-y-2 font-mono text-[11px]">
                    <div>
                      <span className="text-slate-500 text-[10px] block">ORIGINAL FILENAME:</span>
                      <span className="text-slate-200 font-bold break-all">{selectedItem.file_name}</span>
                    </div>

                    <div>
                      <span className="text-slate-500 text-[10px] block">ARTIFACT UUID:</span>
                      <span className="text-slate-400 break-all text-[10px]">{selectedItem.id}</span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-[10px]">
                      <div>
                        <span className="text-slate-500 block">DETECTED TYPE:</span>
                        <span className="text-slate-300">{selectedItem.extracted_metadata?.detected_type || selectedItem.file_type || 'FILE'}</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block">EXACT BYTE SIZE:</span>
                        <span className="text-slate-300">{selectedItem.file_size_bytes} bytes</span>
                      </div>
                      {selectedItem.extracted_metadata?.parser_name && (
                        <div>
                          <span className="text-slate-500 block">PARSER:</span>
                          <span className="text-cyan-300">
                            {selectedItem.extracted_metadata.parser_name}
                            {selectedItem.extracted_metadata.parser_version ? ` v${selectedItem.extracted_metadata.parser_version}` : ''}
                          </span>
                        </div>
                      )}
                      {selectedItem.extracted_metadata?.storage_tier && (
                        <div>
                          <span className="text-slate-500 block">STORAGE TIER:</span>
                          <span className="text-slate-300">{selectedItem.extracted_metadata.storage_tier}</span>
                        </div>
                      )}
                    </div>

                    <div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500 text-[10px]">CRYPTOGRAPHIC SHA-256:</span>
                        <button
                          onClick={() => handleCopyHash(selectedItem.hash_sha256)}
                          className="text-[10px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-mono"
                        >
                          {copiedHash ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          {copiedHash ? 'COPIED' : 'COPY'}
                        </button>
                      </div>
                      <div className="text-cyan-300/90 break-all text-[10px] select-all bg-slate-900 p-1.5 rounded mt-0.5">
                        {selectedItem.hash_sha256}
                      </div>
                    </div>

                    {selectedItem.extracted_metadata?.object_key && (
                      <div>
                        <span className="text-slate-500 text-[10px] block">S3 OBJECT KEY:</span>
                        <div className="text-slate-400 break-all text-[10px] bg-slate-900 p-1.5 rounded mt-0.5">
                          {selectedItem.extracted_metadata.object_key}
                        </div>
                      </div>
                    )}

                    {selectedItem.extracted_metadata && (
                      <details className="pt-1 border-t border-slate-800">
                        <summary className="text-[10px] text-slate-400 cursor-pointer hover:text-slate-200">
                          Raw Extracted Metadata JSON
                        </summary>
                        <pre className="text-[9px] text-slate-400 bg-slate-900 p-2 rounded mt-1 overflow-x-auto max-h-48">
                          {JSON.stringify(selectedItem.extracted_metadata, null, 2)}
                        </pre>
                      </details>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
