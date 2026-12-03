import React, { useMemo, useState } from 'react';
import { ArrowRight, Clock, FileText, ShieldCheck } from 'lucide-react';
import { getRelationshipMeta } from '../utils/knowledgeGraphMetadata';

export default function KnowledgeGraphEvidenceMode({
  edges = [],
  nodesById = {},
  selectedElement,
  elementType,
  onSelectElement
}) {
  const [onlyTimestamped, setOnlyTimestamped] = useState(false);

  const visibleEdges = useMemo(() => {
    const filtered = onlyTimestamped
      ? edges.filter((e) => Boolean(e.timestamp_raw || e.timestamp))
      : edges;
    return filtered;
  }, [edges, onlyTimestamped]);

  const selectNodeById = (id) => {
    const found = nodesById[String(id)];
    if (found) {
      onSelectElement(found, 'node');
    } else {
      onSelectElement({ id: String(id), name: String(id), entity_type: 'ENTITY' }, 'node');
    }
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
      {/* Sub-header */}
      <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-slate-900">
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-100 font-mono">
            Structured Relationship &amp; Supporting Evidence Ledger
          </h3>
          <p className="text-[11px] text-slate-400">
            Showing {visibleEdges.length} verified forensic relationships with artifact, line, timing, and confidence provenance
          </p>
        </div>

        <label className="inline-flex items-center gap-2 text-[11px] font-mono text-slate-300 bg-slate-950 border border-slate-800 px-2.5 py-1 rounded-lg cursor-pointer">
          <input
            type="checkbox"
            checked={onlyTimestamped}
            onChange={(e) => setOnlyTimestamped(e.target.checked)}
            className="accent-cyan-500"
          />
          <span>Timestamped entries only</span>
        </label>
      </div>

      {/* Table */}
      {visibleEdges.length === 0 ? (
        <div className="p-10 text-center text-xs text-slate-500">
          No relationships match the active search or filter criteria.
        </div>
      ) : (
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-slate-950/95 border-b border-slate-800 text-[10px] font-mono uppercase text-slate-400 z-10">
              <tr>
                <th className="py-2.5 px-3">Connected Entities</th>
                <th className="py-2.5 px-3">Relationship</th>
                <th className="py-2.5 px-3">Classification</th>
                <th className="py-2.5 px-3">Confidence</th>
                <th className="py-2.5 px-3">Source Artifact &amp; Line</th>
                <th className="py-2.5 px-3">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {visibleEdges.map((edge, idx) => {
                const rMeta = getRelationshipMeta(edge);
                const isInferred = edge.classification === 'INFERRED';
                const confidenceTier =
                  edge.confidence_level || (edge.confidence >= 0.99 ? 'HIGH' : 'MODERATE');
                const ts = edge.timestamp_raw || edge.timestamp;
                const isRowSelected =
                  elementType === 'edge' &&
                  selectedElement &&
                  selectedElement.source === edge.source &&
                  selectedElement.target === edge.target &&
                  (selectedElement.relationship_type || selectedElement.relationship) === (edge.relationship_type || edge.relationship);

                return (
                  <tr
                    key={`${edge.id || idx}-${edge.source}-${edge.target}`}
                    onClick={() => onSelectElement(edge, 'edge')}
                    className={`cursor-pointer transition-colors ${
                      isRowSelected
                        ? 'bg-cyan-950/35'
                        : rMeta.restrainedHighlight
                        ? 'bg-amber-950/15 hover:bg-amber-950/25'
                        : 'hover:bg-slate-950/70'
                    }`}
                  >
                    <td className="py-2.5 px-3 align-top font-mono text-[11px]">
                      <div className="flex flex-wrap items-center gap-1">
                        <button
                          type="button"
                          onClick={(ev) => {
                            ev.stopPropagation();
                            selectNodeById(edge.source);
                          }}
                          className="text-slate-100 hover:text-cyan-300 underline decoration-slate-700 underline-offset-2 text-left break-all"
                        >
                          {edge.source}
                        </button>
                        <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                        <button
                          type="button"
                          onClick={(ev) => {
                            ev.stopPropagation();
                            selectNodeById(edge.target);
                          }}
                          className="text-cyan-300 hover:text-cyan-200 underline decoration-slate-700 underline-offset-2 text-left break-all"
                        >
                          {edge.target}
                        </button>
                      </div>
                    </td>

                    <td className="py-2.5 px-3 align-top" title={rMeta.tooltip}>
                      <div className={`font-semibold text-[11px] ${rMeta.restrainedHighlight ? 'text-amber-300' : 'text-slate-200'}`}>
                        {rMeta.friendlyLabel}
                      </div>
                      <div className="text-[10px] font-mono text-slate-500">{rMeta.rtype}</div>
                    </td>

                    <td className="py-2.5 px-3 align-top">
                      <span
                        className={`inline-block text-[10px] font-mono px-2 py-0.5 rounded ${
                          isInferred
                            ? 'bg-cyan-950 text-cyan-300 border border-dashed border-cyan-600'
                            : 'bg-emerald-950/80 text-emerald-300 border border-emerald-800'
                        }`}
                      >
                        {edge.classification || 'OBSERVED'}
                      </span>
                    </td>

                    <td className="py-2.5 px-3 align-top font-mono text-[11px]">
                      <span className="inline-flex items-center gap-1 text-slate-200">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        {confidenceTier}
                      </span>
                    </td>

                    <td className="py-2.5 px-3 align-top font-mono text-[10px] text-slate-300">
                      <div className="flex items-start gap-1.5">
                        <FileText className="w-3.5 h-3.5 text-purple-400 shrink-0 mt-0.5" />
                        <span className="break-all">
                          {edge.evidence_source ||
                            `${edge.source_artifact || 'Artifact'}${edge.source_line_reference ? `:${edge.source_line_reference}` : ''}`}
                        </span>
                      </div>
                    </td>

                    <td className="py-2.5 px-3 align-top font-mono text-[10px] whitespace-nowrap">
                      {ts ? (
                        <span className="inline-flex items-center gap-1 text-cyan-300">
                          <Clock className="w-3 h-3 shrink-0" />
                          {ts}
                        </span>
                      ) : (
                        <span className="text-slate-500">Undated</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
