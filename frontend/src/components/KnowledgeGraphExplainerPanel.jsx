import React from 'react';
import {
  Info,
  X,
  PlusCircle,
  Clock,
  FileText,
  ShieldCheck,
  AlertCircle,
  Compass,
  ArrowRight
} from 'lucide-react';
import { buildElementExplanation, getRelationshipMeta } from '../utils/knowledgeGraphMetadata';
import { EntityIcon } from './KnowledgeGraphIcons';

export default function KnowledgeGraphExplainerPanel({
  selectedElement,
  elementType,
  allEdges = [],
  nodesById = {},
  onSelectElement,
  onClearSelection,
  onExpandNode,
  isExpanding = false,
  expandedNodesCount = 0,
  activeMode,
  onOpenInExplore,
  onOpenEvidence
}) {
  const explanation = selectedElement
    ? buildElementExplanation(selectedElement, elementType, allEdges, nodesById)
    : null;

  if (!explanation) {
    return (
      <aside className="w-full lg:w-[340px] xl:w-[380px] shrink-0 bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
        <div className="space-y-3">
          <div className="flex items-center space-x-2 border-b border-slate-800 pb-3">
            <div className="p-1.5 rounded-lg bg-cyan-950/70 border border-cyan-800/60 text-cyan-400">
              <Info className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-xs font-bold text-slate-100 tracking-wide">
                Investigation Explainer Panel
              </h3>
              <p className="text-[10px] text-slate-400">
                Plain-English context grounded in evidence
              </p>
            </div>
          </div>

          <div className="bg-slate-950/80 border border-slate-800/90 rounded-lg p-3.5 space-y-2 text-xs text-slate-300 leading-relaxed">
            <p>
              Select any <strong className="text-cyan-300">entity</strong>,{' '}
              <strong className="text-emerald-300">relationship</strong>, or{' '}
              <strong className="text-slate-100">evidence row</strong> to examine:
            </p>
            <ul className="space-y-1 text-[11px] text-slate-400 list-disc list-inside">
              <li>What the record represents in plain language</li>
              <li>Why it is relevant to the investigation</li>
              <li>What local evidence establishes vs. what remains unknown</li>
              <li>Source artifact, line reference, timestamp, and confidence</li>
            </ul>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
          <div className="text-[10px] font-mono font-bold text-slate-400 uppercase">
            Reading Graph Connections
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-300">
            <span className="inline-block w-6 h-0.5 bg-emerald-500 shrink-0" />
            <span>
              <strong className="text-emerald-400">Observed</strong>: Direct record in one file/log
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-300">
            <span className="inline-block w-6 h-0 border-t-2 border-dashed border-cyan-400 shrink-0" />
            <span>
              <strong className="text-cyan-300">Inferred</strong>: Cross-referenced across two artifacts
            </span>
          </div>
          <div className="flex items-center gap-2 text-[11px] text-slate-300">
            <span className="inline-block w-6 h-0.5 bg-amber-400 shrink-0" />
            <span>
              <strong className="text-amber-300">Notable Auth</strong>: Failed authentication notice
            </span>
          </div>
        </div>
      </aside>
    );
  }

  const isInferred = explanation.classification === 'INFERRED';
  const isObserved = explanation.classification === 'OBSERVED';

  return (
    <aside
      aria-label="Investigation Explainer Panel"
      className="w-full lg:w-[340px] xl:w-[380px] shrink-0 bg-slate-900/95 border border-slate-800 rounded-xl p-4 flex flex-col space-y-3.5 max-h-[760px] overflow-y-auto shadow-lg"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-slate-950 border border-slate-700 text-cyan-400 shrink-0 mt-0.5">
            <EntityIcon iconKey={explanation.iconKey} className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 block">
              {elementType === 'node' ? 'Selected Entity' : 'Selected Relationship'}
            </span>
            <h3 className="text-sm font-bold text-slate-100 break-words leading-snug">
              {explanation.title}
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5 break-words">
              {explanation.subtitle}
            </p>
          </div>
        </div>
        <button
          onClick={onClearSelection}
          title="Close explainer"
          className="text-slate-400 hover:text-slate-200 p-1 rounded hover:bg-slate-800 transition-colors shrink-0"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Classification + Confidence + Timestamp pills */}
      <div className="grid grid-cols-2 gap-2 text-[11px]">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2">
          <span className="text-[9px] font-mono uppercase text-slate-500 block">Classification</span>
          <span
            className={`font-mono font-bold ${
              isObserved ? 'text-emerald-400' : isInferred ? 'text-cyan-300' : 'text-slate-300'
            }`}
          >
            {explanation.classification}
          </span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2">
          <span className="text-[9px] font-mono uppercase text-slate-500 block">Confidence Level</span>
          <span className="font-mono font-bold text-slate-200 flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            {explanation.confidenceLevel}
          </span>
        </div>
      </div>

      {/* Action Buttons for Node */}
      {elementType === 'node' && (
        <div className="flex flex-wrap gap-2">
          <button
            onClick={onExpandNode}
            disabled={isExpanding}
            className="flex-1 flex items-center justify-center gap-1.5 px-2.5 py-1.5 bg-cyan-950/90 hover:bg-cyan-900 text-cyan-200 text-[11px] font-mono rounded-lg border border-cyan-800/90 disabled:opacity-50 transition-colors"
          >
            <PlusCircle className={`w-3.5 h-3.5 ${isExpanding ? 'animate-spin' : ''}`} />
            <span>{isExpanding ? 'EXPANDING...' : 'EXPAND CONNECTIONS'}</span>
          </button>
          {activeMode !== 'explore' && onOpenInExplore && (
            <button
              onClick={() => onOpenInExplore(selectedElement)}
              className="flex items-center justify-center gap-1 px-2.5 py-1.5 bg-slate-950 hover:bg-slate-800 text-slate-200 text-[11px] font-mono rounded-lg border border-slate-700 transition-colors"
            >
              <Compass className="w-3.5 h-3.5 text-cyan-400" />
              <span>IN GRAPH</span>
            </button>
          )}
        </div>
      )}

      {expandedNodesCount > 0 && elementType === 'node' && (
        <div className="text-[10px] font-mono text-emerald-400 bg-emerald-950/30 border border-emerald-900/60 px-2.5 py-1 rounded">
          +{expandedNodesCount} neighbor node{expandedNodesCount === 1 ? '' : 's'} loaded via API expansion
        </div>
      )}

      {/* Structured Explainer Sections */}
      <div className="space-y-2.5 text-xs">
        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
          <span className="text-[10px] font-mono font-bold uppercase text-cyan-400 block">
            What Is This?
          </span>
          <p className="text-slate-200 text-[11px] leading-relaxed">{explanation.whatIsThis}</p>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
          <span className="text-[10px] font-mono font-bold uppercase text-slate-400 block">
            Why Is It Relevant?
          </span>
          <p className="text-slate-300 text-[11px] leading-relaxed">{explanation.whyRelevant}</p>
        </div>

        <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-1">
          <span className="text-[10px] font-mono font-bold uppercase text-emerald-400 block">
            What Does the Evidence Establish?
          </span>
          <p className="text-slate-200 text-[11px] leading-relaxed">{explanation.whatEstablished}</p>
        </div>

        <div className="bg-amber-950/20 border border-amber-900/50 rounded-lg p-3 space-y-1">
          <span className="text-[10px] font-mono font-bold uppercase text-amber-300 flex items-center gap-1">
            <AlertCircle className="w-3 h-3 shrink-0" />
            <span>What Remains Unknown?</span>
          </span>
          <p className="text-slate-300 text-[11px] leading-relaxed">{explanation.whatRemainsUnknown}</p>
        </div>

        {/* Source Artifact, Line Number & Timestamp */}
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2">
          <span className="text-[10px] font-mono font-bold uppercase text-slate-400 block">
            Provenance &amp; Timing
          </span>
          <div className="space-y-1.5 text-[11px] font-mono">
            <div className="flex items-start gap-2 text-slate-300">
              <FileText className="w-3.5 h-3.5 text-purple-400 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <span className="text-slate-500 block text-[9px] uppercase">Source Artifact &amp; Location</span>
                <span className="text-slate-200 break-all">{explanation.evidenceSource}</span>
                {onOpenEvidence && explanation.sourceArtifact && explanation.sourceArtifact !== 'Not specified' && (
                  <button
                    type="button"
                    onClick={() => {
                      const raw = String(explanation.sourceArtifact);
                      const clean = raw.includes(':') ? raw.split(':').pop() : raw;
                      const file = clean.split(/[/\\]/).pop();
                      onOpenEvidence(file || raw);
                    }}
                    className="mt-1 block text-[10px] font-mono text-cyan-400 hover:text-cyan-300 underline"
                  >
                    Open source artifact in Evidence Vault →
                  </button>
                )}
              </div>
            </div>
            <div className="flex items-start gap-2 text-slate-300">
              <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <span className="text-slate-500 block text-[9px] uppercase">Recorded Timestamp</span>
                <span className="text-slate-200 break-words">
                  {explanation.timestamp ? explanation.timestamp : 'Not recorded in source artifact (undated/static)'}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Supporting Evidence / Connected Links */}
        {explanation.supportingEvidence && explanation.supportingEvidence.length > 0 && (
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2">
            <span className="text-[10px] font-mono font-bold uppercase text-slate-400 block">
              Supporting Evidence ({explanation.supportingEvidence.length})
            </span>
            <div className="space-y-1.5">
              {explanation.supportingEvidence.map((item, idx) => (
                <div
                  key={idx}
                  className={`p-2 rounded border border-slate-800/90 bg-slate-900/70 text-[11px] ${
                    item.edge ? 'hover:border-cyan-700/80 cursor-pointer transition-colors' : ''
                  }`}
                  onClick={() => item.edge && onSelectElement && onSelectElement(item.edge, 'edge')}
                >
                  <div className="flex items-center justify-between gap-1 text-slate-200 font-medium">
                    <span className="truncate">{item.summary}</span>
                    {item.edge && <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />}
                  </div>
                  {item.evidenceSource && (
                    <div className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                      {item.evidenceSource}
                    </div>
                  )}
                  {item.edge && (
                    <div className="text-[9px] font-mono text-cyan-400/90 mt-0.5">
                      {getRelationshipMeta(item.edge).rtype} • {item.edge.classification || 'OBSERVED'}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
