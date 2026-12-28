import React, { useMemo } from 'react';
import { ArrowRight, Compass, Eye, Layers } from 'lucide-react';
import {
  INVESTIGATION_CATEGORIES,
  getEntityMeta,
  getFriendlyEntityDisplay,
  getRelationshipMeta,
  edgeMatchesCategory,
  nodeMatchesCategory
} from '../utils/knowledgeGraphMetadata';
import { EntityIcon } from './KnowledgeGraphIcons';

export default function KnowledgeGraphOverviewMode({
  nodes = [],
  edges = [],
  nodesById = {},
  selectedCategory,
  onSelectCategory,
  selectedElement,
  elementType,
  onSelectElement,
  onOpenExploreWithCategory
}) {
  const resolveNodeLabel = (id) => {
    const k = String(id || '');
    const n = nodesById[k];
    return n ? (n.name || n.id) : k;
  };
  // Compute real backend counts for each of the 5 investigation categories
  const categoryStats = useMemo(() => {
    return INVESTIGATION_CATEGORIES.map((cat) => {
      const catNodes = nodes.filter((n) => nodeMatchesCategory(n, cat.id, edges));
      const catEdges = edges.filter((e) => edgeMatchesCategory(e, cat.id));
      return {
        ...cat,
        entityCount: catNodes.length,
        relationshipCount: catEdges.length,
        nodes: catNodes,
        edges: catEdges,
      };
    });
  }, [nodes, edges]);

  const activeCatStats = categoryStats.find((c) => c.id === selectedCategory) || null;
  const displayedNodes = activeCatStats ? activeCatStats.nodes : nodes;
  const displayedEdges = activeCatStats ? activeCatStats.edges : edges;

  // Degree counts for ranking key entities and connections
  const degreeMap = useMemo(() => {
    const map = {};
    for (const e of edges) {
      const s = String(e.source || e.source_id || '');
      const t = String(e.target || e.target_id || '');
      map[s] = (map[s] || 0) + 1;
      map[t] = (map[t] || 0) + 1;
    }
    return map;
  }, [edges]);

  // Prioritize notable, inferred, or high-signal connections for the simplified investigation map
  const keyConnections = useMemo(() => {
    const scored = [...displayedEdges].sort((a, b) => {
      const ma = getRelationshipMeta(a);
      const mb = getRelationshipMeta(b);
      const scoreA = (a.classification === 'INFERRED' ? 4 : 0) + (ma.restrainedHighlight ? 3 : 0) + (ma.notable ? 2 : 0) + (a.timestamp ? 1 : 0);
      const scoreB = (b.classification === 'INFERRED' ? 4 : 0) + (mb.restrainedHighlight ? 3 : 0) + (mb.notable ? 2 : 0) + (b.timestamp ? 1 : 0);
      return scoreB - scoreA;
    });
    return scored.slice(0, 12);
  }, [displayedEdges]);

  const orderedEntities = useMemo(() => {
    return [...displayedNodes].sort((a, b) => (degreeMap[String(b.id)] || 0) - (degreeMap[String(a.id)] || 0));
  }, [displayedNodes, degreeMap]);

  return (
    <div className="space-y-4">
      {/* 1. Five Investigation Category Cards */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
          <div className="flex items-center gap-2">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-200 font-mono">
              Investigation Activity Domains
            </h3>
          </div>
          <span className="text-[11px] text-slate-400">
            Click any domain to focus entities and connections (navigation grouping only, not a risk claim)
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-3">
          {categoryStats.map((cat) => {
            const isActive = selectedCategory === cat.id;
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => onSelectCategory(isActive ? 'ALL' : cat.id)}
                className={`text-left p-3.5 rounded-xl border transition-all ${
                  isActive
                    ? `${cat.accentBg} border-cyan-400 ring-1 ring-cyan-400/40 shadow-md`
                    : `bg-slate-900/90 ${cat.accentBorder} hover:bg-slate-900`
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className={`p-1.5 rounded-lg bg-slate-950/90 border border-slate-800 ${cat.accentText}`}>
                    <EntityIcon iconKey={cat.iconKey} className="w-4 h-4" />
                  </span>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                    {cat.entityCount} entities • {cat.relationshipCount} links
                  </span>
                </div>
                <div className="text-xs font-bold text-slate-100">{cat.title}</div>
                <p className="text-[11px] text-slate-400 mt-1 leading-snug">{cat.description}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* 2. Simplified Investigation Map & Category Explorer */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Left: Key Connections Map */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div>
              <h4 className="text-xs font-bold text-slate-100 uppercase font-mono tracking-wider">
                {activeCatStats ? `${activeCatStats.title} — Key Connections` : 'Simplified Investigation Map'}
              </h4>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Showing {keyConnections.length} of {displayedEdges.length} connections • Click any link to inspect provenance
              </p>
            </div>
            {onOpenExploreWithCategory && (
              <button
                type="button"
                onClick={() => onOpenExploreWithCategory(selectedCategory)}
                className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 text-cyan-300 border border-slate-700 text-[10px] font-mono shrink-0 transition-colors"
              >
                <Compass className="w-3.5 h-3.5" />
                <span>OPEN GRAPH</span>
              </button>
            )}
          </div>

          {keyConnections.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No connections match the current search or filter criteria.
            </div>
          ) : (
            <div className="space-y-2 max-h-[430px] overflow-y-auto pr-1">
              {keyConnections.map((edge, idx) => {
                const rMeta = getRelationshipMeta(edge);
                const isSelected =
                  elementType === 'edge' &&
                  selectedElement &&
                  selectedElement.source === edge.source &&
                  selectedElement.target === edge.target &&
                  (selectedElement.relationship_type || selectedElement.relationship) === (edge.relationship_type || edge.relationship);
                const isInferred = edge.classification === 'INFERRED';
                const highlightBorder = rMeta.restrainedHighlight
                  ? 'border-amber-700/70 bg-amber-950/15'
                  : isSelected
                  ? 'border-cyan-400 bg-cyan-950/30'
                  : 'border-slate-800 bg-slate-950/75 hover:border-slate-700';

                return (
                  <button
                    key={`${edge.id || idx}-${edge.source}-${edge.target}`}
                    type="button"
                    onClick={() => onSelectElement(edge, 'edge')}
                    title={rMeta.tooltip}
                    className={`w-full text-left p-2.5 rounded-lg border transition-colors ${highlightBorder}`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-1.5 min-w-0 font-mono">
                        <span className="text-slate-100 font-semibold truncate max-w-[145px]" title={resolveNodeLabel(edge.source)}>{resolveNodeLabel(edge.source)}</span>
                        <ArrowRight className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        <span className="text-cyan-300 font-semibold truncate max-w-[155px]" title={resolveNodeLabel(edge.target)}>{resolveNodeLabel(edge.target)}</span>
                      </div>
                      <span
                        className={`text-[9px] font-mono px-1.5 py-0.5 rounded shrink-0 ${
                          isInferred
                            ? 'bg-cyan-950 text-cyan-300 border border-dashed border-cyan-600'
                            : 'bg-emerald-950/80 text-emerald-300 border border-emerald-800'
                        }`}
                      >
                        {edge.classification || 'OBSERVED'}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 mt-1.5 text-[10px]">
                      <span className={rMeta.restrainedHighlight ? 'text-amber-300 font-medium' : 'text-slate-300 font-medium'}>
                        {rMeta.friendlyLabel}
                      </span>
                      <span className="font-mono text-slate-500 truncate max-w-[230px]">
                        {edge.evidence_source || edge.source_artifact}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Category Entities List */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div>
              <h4 className="text-xs font-bold text-slate-100 uppercase font-mono tracking-wider">
                {activeCatStats ? `${activeCatStats.title} — Entities (${orderedEntities.length})` : `All Entities (${orderedEntities.length})`}
              </h4>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Organized with plain-language roles • Click an entity to inspect evidence &amp; unknowns
              </p>
            </div>
            {selectedCategory !== 'ALL' && (
              <button
                type="button"
                onClick={() => onSelectCategory('ALL')}
                className="text-[10px] font-mono px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-300 hover:text-white transition-colors"
              >
                SHOW ALL
              </button>
            )}
          </div>

          {orderedEntities.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No entities match the current search or filter criteria.
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-[430px] overflow-y-auto pr-1">
              {orderedEntities.map((node) => {
                const eMeta = getEntityMeta(node);
                const isSelected =
                  elementType === 'node' && selectedElement && String(selectedElement.id) === String(node.id);
                const deg = degreeMap[String(node.id)] || 0;

                return (
                  <button
                    key={String(node.id)}
                    type="button"
                    onClick={() => onSelectElement(node, 'node')}
                    className={`text-left p-2.5 rounded-lg border transition-colors flex items-start gap-2.5 ${
                      isSelected
                        ? 'bg-cyan-950/35 border-cyan-400'
                        : 'bg-slate-950/80 border-slate-800 hover:border-slate-700 hover:bg-slate-950'
                    }`}
                  >
                    <div
                      className="p-1.5 rounded-md border shrink-0 mt-0.5"
                      style={{
                        backgroundColor: eMeta.nodeBg,
                        borderColor: eMeta.nodeBorder,
                        color: eMeta.nodeText
                      }}
                    >
                      <EntityIcon iconKey={eMeta.iconKey} className="w-3.5 h-3.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-100 truncate">
                        {getFriendlyEntityDisplay(node)}
                      </div>
                      <div className="flex items-center justify-between gap-1 mt-0.5">
                        <span className="text-[10px] text-slate-400 truncate">{eMeta.friendlyLabel}</span>
                        <span className="text-[9px] font-mono text-slate-500 shrink-0">
                          {deg} {deg === 1 ? 'link' : 'links'}
                        </span>
                      </div>
                    </div>
                    <Eye className="w-3.5 h-3.5 text-slate-600 shrink-0 mt-1" />
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
