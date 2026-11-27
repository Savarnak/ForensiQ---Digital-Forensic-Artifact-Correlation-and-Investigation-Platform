import React, { useState, useMemo } from 'react';
import {
  Search,
  Filter,
  FileText,
  CheckCircle,
  Database,
  Tag,
  Sparkles,
  Layers,
  HelpCircle,
  Info,
  ExternalLink,
  ChevronRight,
  ShieldAlert
} from 'lucide-react';

export default function FindingsViewer({ orchestratorResults }) {
  const [filterCategory, setFilterCategory] = useState('ALL');
  const [filterTool, setFilterTool] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');

  const rawFindings = orchestratorResults?.findings?.raw || [];
  const standardizedFindings = orchestratorResults?.findings?.standardized || [];

  if (rawFindings.length === 0 && standardizedFindings.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500 text-xs font-mono space-y-2">
        <FileText className="w-8 h-8 text-slate-600 mx-auto" />
        <p className="font-bold text-slate-400">Standardized Evidence Findings Workspace</p>
        <p className="text-[11px] text-slate-600 font-sans">
          No findings extracted yet. Run the ForensiQ investigation to extract and standardize findings across evidence files.
        </p>
      </div>
    );
  }

  // Categorize findings into Facts, Correlations, Hypotheses, AI Interpretations
  const categorizeFinding = (finding) => {
    const ftype = (finding.finding_type || '').toUpperCase();
    const tool = (finding.tool_name || '').toUpperCase();

    if (ftype.includes('OCR') || ftype.includes('METADATA') || ftype.includes('HASH') || tool.includes('METADATA') || tool.includes('OCR')) {
      return 'FACT';
    }
    if (ftype.includes('CORRELATION') || ftype.includes('RELATION') || tool.includes('FUSION') || tool.includes('SEARCH')) {
      return 'CORRELATION';
    }
    if (ftype.includes('GAP') || ftype.includes('CONTRADICTION') || ftype.includes('ANOMALY')) {
      return 'ANOMALY';
    }
    if (ftype.includes('LEAD') || ftype.includes('HYPOTHESIS') || tool.includes('LLM') || tool.includes('PLANNER')) {
      return 'INTERPRETATION';
    }
    return 'FACT';
  };

  const categorizedItems = useMemo(() => {
    return rawFindings.map((f) => ({
      ...f,
      category: categorizeFinding(f)
    }));
  }, [rawFindings]);

  // Unique tools for filter
  const tools = ['ALL', ...new Set(rawFindings.map((f) => f.tool_name).filter(Boolean))];

  const filteredFindings = useMemo(() => {
    return categorizedItems.filter((f) => {
      const matchesCat = filterCategory === 'ALL' || f.category === filterCategory;
      const matchesTool = filterTool === 'ALL' || f.tool_name === filterTool;
      const q = searchQuery.toLowerCase();
      const matchesSearch =
        !searchQuery ||
        JSON.stringify(f).toLowerCase().includes(q) ||
        (f.finding_type && f.finding_type.toLowerCase().includes(q)) ||
        (f.tool_name && f.tool_name.toLowerCase().includes(q));
      return matchesCat && matchesTool && matchesSearch;
    });
  }, [categorizedItems, filterCategory, filterTool, searchQuery]);

  const getCategoryBadge = (cat) => {
    switch (cat) {
      case 'FACT':
        return <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">EXTRACTED FACT</span>;
      case 'CORRELATION':
        return <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold">CORRELATION</span>;
      case 'ANOMALY':
        return <span className="px-2 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-800 font-bold">ANOMALY / GAP</span>;
      case 'INTERPRETATION':
        return <span className="px-2 py-0.5 rounded text-[10px] bg-purple-950 text-purple-300 border border-purple-800 font-bold">AI INTERPRETATION</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] bg-slate-900 text-slate-300 border border-slate-700 font-bold">FINDING</span>;
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <FileText className="w-5 h-5 text-cyan-400" />
            Standardized Forensic Findings ({filteredFindings.length} Items)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Categorized forensic facts, relational correlations, and investigative hypotheses with strict evidence citation.
          </p>
        </div>

        {/* Filter and Search */}
        <div className="flex items-center space-x-3 w-full md:w-auto font-mono text-xs">
          <div className="relative flex-1 md:w-48">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search findings..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <select
            value={filterTool}
            onChange={(e) => setFilterTool(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-300 focus:outline-none"
          >
            {tools.map((t) => (
              <option key={t} value={t}>
                {t === 'ALL' ? 'ALL TOOLS' : t}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Category Filter Tabs */}
      <div className="flex items-center space-x-2 border-b border-slate-800 pb-2 font-mono text-xs overflow-x-auto">
        <button
          onClick={() => setFilterCategory('ALL')}
          className={`px-3 py-1.5 rounded-lg border transition ${
            filterCategory === 'ALL'
              ? 'bg-slate-800 border-cyan-500 text-cyan-300 font-bold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          ALL FINDINGS ({categorizedItems.length})
        </button>

        <button
          onClick={() => setFilterCategory('FACT')}
          className={`px-3 py-1.5 rounded-lg border transition ${
            filterCategory === 'FACT'
              ? 'bg-emerald-950 border-emerald-500 text-emerald-300 font-bold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          FACTS ({categorizedItems.filter((i) => i.category === 'FACT').length})
        </button>

        <button
          onClick={() => setFilterCategory('CORRELATION')}
          className={`px-3 py-1.5 rounded-lg border transition ${
            filterCategory === 'CORRELATION'
              ? 'bg-cyan-950 border-cyan-500 text-cyan-300 font-bold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          CORRELATIONS ({categorizedItems.filter((i) => i.category === 'CORRELATION').length})
        </button>

        <button
          onClick={() => setFilterCategory('ANOMALY')}
          className={`px-3 py-1.5 rounded-lg border transition ${
            filterCategory === 'ANOMALY'
              ? 'bg-amber-950 border-amber-500 text-amber-300 font-bold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          ANOMALIES & GAPS ({categorizedItems.filter((i) => i.category === 'ANOMALY').length})
        </button>

        <button
          onClick={() => setFilterCategory('INTERPRETATION')}
          className={`px-3 py-1.5 rounded-lg border transition ${
            filterCategory === 'INTERPRETATION'
              ? 'bg-purple-950 border-purple-500 text-purple-300 font-bold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          AI INTERPRETATIONS ({categorizedItems.filter((i) => i.category === 'INTERPRETATION').length})
        </button>
      </div>

      {/* Findings List */}
      <div className="space-y-3 font-mono text-xs">
        {filteredFindings.map((finding, idx) => {
          const provenance = finding.provenance || {};
          const sourceEv = provenance.source_evidence || finding.evidence_id || 'Uploaded Evidence';
          const content = finding.content || {};

          return (
            <div key={idx} className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 hover:border-slate-700 transition">
              <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-2">
                <div className="flex items-center space-x-2">
                  {getCategoryBadge(finding.category)}
                  <span className="px-2 py-0.5 rounded text-[10px] bg-slate-900 text-cyan-400 border border-slate-800 font-bold">
                    {finding.tool_name}
                  </span>
                  <span className="px-2 py-0.5 rounded text-[10px] bg-slate-900 text-slate-400 border border-slate-800">
                    TYPE: {finding.finding_type}
                  </span>
                </div>

                {/* Clear Source Evidence Citation Badge */}
                <div className="flex items-center space-x-1.5 bg-slate-900 border border-slate-800 px-2.5 py-1 rounded-md text-[11px] text-cyan-300">
                  <Tag className="w-3 h-3 text-cyan-400" />
                  <span className="text-slate-400 text-[10px]">PROVENANCE:</span>
                  <span className="font-bold text-emerald-400">{sourceEv}</span>
                </div>
              </div>

              {/* Finding Content */}
              <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800/80 text-[11px] text-slate-300 leading-relaxed font-sans">
                <pre className="whitespace-pre-wrap font-mono text-slate-300 text-[11px] max-h-48 overflow-y-auto">
                  {typeof content === 'object' ? JSON.stringify(content, null, 2) : String(content)}
                </pre>
              </div>

              {/* Provenance Metadata Footer */}
              <div className="flex items-center justify-between pt-1 text-[10px] text-slate-500">
                <span>Extracted At: <strong className="text-slate-400">{provenance.extracted_at || 'During LangGraph Run'}</strong></span>
                {provenance.evidence_id && (
                  <span>Evidence ID: <strong className="text-slate-400">{provenance.evidence_id}</strong></span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
