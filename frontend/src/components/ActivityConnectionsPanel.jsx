import React, { useEffect, useMemo, useState, useCallback } from 'react';
import {
  ReactFlow,
  MiniMap,
  Controls,
  Background,
  MarkerType,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GitBranch, RefreshCw, AlertCircle, X, Network, List } from 'lucide-react';
import { fetchCaseFindings } from '../services/api';

function layoutActivityNodes(nodeIds, actMap) {
  const cols = Math.max(2, Math.ceil(Math.sqrt(nodeIds.length)));
  const colGap = 280;
  const rowGap = 115;
  return nodeIds.map((id, idx) => {
    const a = actMap[id];
    const col = idx % cols;
    const row = Math.floor(idx / cols);
    return {
      id,
      position: { x: 30 + col * colGap, y: 30 + row * rowGap },
      data: {
        label: (
          <div className="text-left leading-tight">
            <div className="font-bold text-[11px] text-slate-100 truncate max-w-[195px]">
              {a?.application_or_object || id}
            </div>
            <div className="text-[9px] text-slate-400 truncate max-w-[195px]">
              {a?.activity_category ? a.activity_category.replace(/_/g, ' ') : 'Activity'}
            </div>
          </div>
        ),
        activity: a,
      },
      style: {
        background: '#0f172a',
        border: '1px solid #334155',
        borderRadius: 10,
        padding: '8px 10px',
        width: 220,
        color: '#e2e8f0',
      },
    };
  });
}

export default function ActivityConnectionsPanel({ activeCase, onOpenEvidence }) {
  const caseId = activeCase?.id || '';
  const [rels, setRels] = useState([]);
  const [acts, setActs] = useState([]);
  const [chains, setChains] = useState([]);
  const [chainFilter, setChainFilter] = useState('ALL');
  const [viewMode, setViewMode] = useState('graph'); // 'graph' | 'ledger'
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    setSelected(null);
    setChainFilter('ALL');
    if (!caseId) {
      setRels([]);
      setActs([]);
      setChains([]);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    setLoading(true);
    setError(null);
    Promise.all([
      fetchCaseFindings(caseId, { findingType: 'ACTIVITY_RELATIONSHIP', limit: 200, signal: controller.signal }),
      fetchCaseFindings(caseId, { findingType: 'RECONSTRUCTED_ACTIVITY', limit: 200, signal: controller.signal }),
      fetchCaseFindings(caseId, { findingType: 'ACTIVITY_CHAIN', limit: 50, signal: controller.signal }),
    ])
      .then(([rRes, aRes, cRes]) => {
        if (cancelled) return;
        setRels(rRes?.items || []);
        setActs(aRes?.items || []);
        setChains(cRes?.items || []);
      })
      .catch((err) => {
        if (!cancelled && err?.name !== 'AbortError') {
          setError(err?.message || 'Failed to load activity connections.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [caseId]);

  const actMap = useMemo(() => {
    const m = {};
    for (const row of acts) {
      const a = row.content || {};
      if (a.activity_id) m[a.activity_id] = a;
    }
    return m;
  }, [acts]);

  const allowedRelIds = useMemo(() => {
    if (chainFilter === 'ALL') return null;
    const ch = chains.find((c) => c.content?.chain_id === chainFilter);
    return new Set(ch?.content?.relationship_ids || []);
  }, [chainFilter, chains]);

  const filteredRels = useMemo(() => {
    return rels.filter((row) => !allowedRelIds || allowedRelIds.has(row.content?.relationship_id));
  }, [rels, allowedRelIds]);

  const { flowNodes, flowEdges } = useMemo(() => {
    const idSet = new Set();
    const edges = [];
    for (const row of filteredRels) {
      const r = row.content || {};
      if (!r.source_activity_id || !r.target_activity_id) continue;
      idSet.add(r.source_activity_id);
      idSet.add(r.target_activity_id);
      const isExact = r.observation_status === 'OBSERVED_EXACT_IDENTIFIER';
      edges.push({
        id: r.relationship_id || row.id,
        source: r.source_activity_id,
        target: r.target_activity_id,
        label: isExact ? 'Exact ID' : 'Inferred',
        labelStyle: { fill: isExact ? '#6ee7b7' : '#fcd34d', fontSize: 10 },
        labelBgStyle: { fill: '#020617', fillOpacity: 0.85 },
        style: {
          stroke: isExact ? '#10b981' : '#f59e0b',
          strokeWidth: 2,
          strokeDasharray: isExact ? undefined : '6 4',
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isExact ? '#10b981' : '#f59e0b',
        },
        data: { rel: r },
      });
    }
    return {
      flowNodes: layoutActivityNodes(Array.from(idSet), actMap),
      flowEdges: edges,
    };
  }, [filteredRels, actMap]);

  const onNodeClick = useCallback((_evt, node) => {
    const a = actMap[node.id];
    if (a) setSelected({ type: 'activity', activity: a });
  }, [actMap]);

  const onEdgeClick = useCallback((_evt, edge) => {
    const r = edge.data?.rel;
    if (r) {
      setSelected({
        type: 'relationship',
        rel: r,
        src: actMap[r.source_activity_id],
        dst: actMap[r.target_activity_id],
      });
    }
  }, [actMap]);

  if (loading) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex items-center gap-2 text-xs text-slate-400">
        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" /> Loading supplemental activity connections...
      </div>
    );
  }
  if (error) {
    return (
      <div className="bg-slate-900 border border-rose-900/60 rounded-xl p-4 flex items-center gap-2 text-xs text-rose-300">
        <AlertCircle className="w-4 h-4 shrink-0" /> {error}
      </div>
    );
  }
  if (rels.length === 0) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-center text-xs text-slate-400">
        No supplemental activity connections are stored for this case.
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <GitBranch className="w-4 h-4 text-cyan-400" />
          <h3 className="text-xs font-bold text-slate-100 uppercase tracking-wider">
            Supplemental Activity Connections ({filteredRels.length} / {rels.length})
          </h3>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-3 text-[10px] text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 border-t-2 border-solid border-emerald-400" /> Exact ID match
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 border-t-2 border-dashed border-amber-400" /> Filename match (inferred)
            </span>
          </div>
          <div role="tablist" aria-label="Activity connections view mode" className="inline-flex bg-slate-950 p-0.5 rounded-lg border border-slate-800">
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'graph'}
              onClick={() => setViewMode('graph')}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1 ${viewMode === 'graph' ? 'bg-cyan-950 text-cyan-200 border border-cyan-700' : 'text-slate-400'}`}
            >
              <Network className="w-3 h-3" /> Graph
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'ledger'}
              onClick={() => setViewMode('ledger')}
              className={`px-2.5 py-1 rounded text-[11px] font-mono flex items-center gap-1 ${viewMode === 'ledger' ? 'bg-cyan-950 text-cyan-200 border border-cyan-700' : 'text-slate-400'}`}
            >
              <List className="w-3 h-3" /> Ledger
            </button>
          </div>
        </div>
      </div>

      {/* Chain Filters */}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setChainFilter('ALL')}
          className={`px-2.5 py-1 rounded-lg text-xs border ${chainFilter === 'ALL' ? 'bg-cyan-950 border-cyan-500 text-cyan-200' : 'bg-slate-950 border-slate-800 text-slate-400'}`}
        >
          All chains ({rels.length})
        </button>
        {chains.map((c) => {
          const ch = c.content || {};
          return (
            <button
              key={ch.chain_id}
              type="button"
              onClick={() => setChainFilter(ch.chain_id)}
              className={`px-2.5 py-1 rounded-lg text-xs border ${chainFilter === ch.chain_id ? 'bg-cyan-950 border-cyan-500 text-cyan-200' : 'bg-slate-950 border-slate-800 text-slate-400'}`}
            >
              {ch.title}
            </button>
          );
        })}
      </div>

      {/* Interactive Network Graph Mode */}
      {viewMode === 'graph' && (
        <div className="h-[460px] w-full bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <ReactFlow
            key={`${caseId}-${chainFilter}`}
            nodes={flowNodes}
            edges={flowEdges}
            onNodeClick={onNodeClick}
            onEdgeClick={onEdgeClick}
            fitView
            fitViewOptions={{ padding: 0.25, maxZoom: 1.0 }}
            minZoom={0.2}
            maxZoom={2.0}
          >
            <Background color="#1e293b" gap={22} size={1} />
            <Controls className="bg-slate-900 border-slate-800 fill-slate-400" />
            <MiniMap
              nodeColor="#06b6d4"
              maskColor="rgba(15, 23, 42, 0.78)"
              className="bg-slate-950 border border-slate-800 rounded"
            />
          </ReactFlow>
        </div>
      )}

      {/* Relationship Ledger Mode */}
      {viewMode === 'ledger' && (
        <div className="space-y-2 max-h-[480px] overflow-y-auto pr-1">
          {filteredRels.map((row) => {
            const r = row.content || {};
            const src = actMap[r.source_activity_id];
            const dst = actMap[r.target_activity_id];
            const isExact = r.observation_status === 'OBSERVED_EXACT_IDENTIFIER';
            return (
              <button
                key={row.id}
                type="button"
                onClick={() => setSelected({ type: 'relationship', rel: r, src, dst })}
                className="w-full text-left bg-slate-950/70 border border-slate-800 hover:border-cyan-500 rounded-xl p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="font-semibold text-slate-100 truncate max-w-[220px]">{src?.application_or_object || r.source_activity_id}</span>
                  <span className={`inline-block w-8 border-t-2 ${isExact ? 'border-solid border-emerald-400' : 'border-dashed border-amber-400'}`} />
                  <span className="font-semibold text-slate-100 truncate max-w-[220px]">{dst?.application_or_object || r.target_activity_id}</span>
                </div>
                <span className={`text-[10px] px-2 py-0.5 rounded-full border shrink-0 ${isExact ? 'bg-emerald-950/60 border-emerald-800 text-emerald-200' : 'bg-amber-950/60 border-amber-800 text-amber-200'}`}>
                  {isExact ? 'Exact ID' : 'Inferred filename'}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Evidence-Backed Detail Panel */}
      {selected && (
        <div className="bg-slate-950 border border-cyan-800 rounded-xl p-3.5 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold text-cyan-300">
              {selected.type === 'activity'
                ? (selected.activity.application_or_object || selected.activity.activity_id)
                : String(selected.rel.relationship_type || '').replace(/_/g, ' ')}
            </span>
            <button type="button" onClick={() => setSelected(null)} className="text-slate-400 hover:text-slate-100">
              <X className="w-4 h-4" />
            </button>
          </div>
          {selected.type === 'relationship' && (
            <p className="text-slate-300 text-[11px]">{selected.rel.rationale}</p>
          )}
          {selected.type === 'activity' && (
            <div className="text-[11px] text-slate-300 space-y-0.5">
              <div>Category: <span className="text-cyan-200">{String(selected.activity.activity_category || '').replace(/_/g, ' ')}</span></div>
              <div>Action: <span className="text-slate-400">{selected.activity.action || 'N/A'}</span></div>
            </div>
          )}
          <div className="flex flex-wrap gap-1.5">
            {((selected.type === 'activity'
              ? selected.activity.supporting_evidence_ids
              : selected.rel.supporting_evidence_ids) || []).map((eid) => (
              <button
                key={eid}
                type="button"
                onClick={() => onOpenEvidence && onOpenEvidence(eid)}
                className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-emerald-300 hover:border-cyan-500"
              >
                {eid}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
