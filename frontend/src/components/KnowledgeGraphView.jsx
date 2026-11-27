import React, { useState, useMemo, useCallback } from 'react';
import {
  ReactFlow,
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  MarkerType
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Share2,
  Server,
  User,
  Smartphone,
  MapPin,
  FileText,
  Calendar,
  Search,
  Filter,
  Info,
  ExternalLink,
  ShieldAlert,
  ZoomIn,
  RefreshCw,
  X
} from 'lucide-react';

const NODE_COLORS = {
  Person: { bg: '#064e3b', border: '#10b981', text: '#6ee7b7', badge: 'bg-emerald-950 text-emerald-300 border-emerald-800' },
  Account: { bg: '#083344', border: '#06b6d4', text: '#67e8f9', badge: 'bg-cyan-950 text-cyan-300 border-cyan-800' },
  Device: { bg: '#451a03', border: '#f59e0b', text: '#fcd34d', badge: 'bg-amber-950 text-amber-300 border-amber-800' },
  Location: { bg: '#4c0519', border: '#f43f5e', text: '#fda4af', badge: 'bg-rose-950 text-rose-300 border-rose-800' },
  Evidence: { bg: '#3b0764', border: '#a855f7', text: '#d8b4fe', badge: 'bg-purple-950 text-purple-300 border-purple-800' },
  Event: { bg: '#172554', border: '#3b82f6', text: '#93c5fd', badge: 'bg-blue-950 text-blue-300 border-blue-800' },
  IP_Address: { bg: '#164e63', border: '#14b8a6', text: '#5eead4', badge: 'bg-teal-950 text-teal-300 border-teal-800' },
  Organization: { bg: '#1e1b4b', border: '#6366f1', text: '#a5b4fc', badge: 'bg-indigo-950 text-indigo-300 border-indigo-800' },
  Default: { bg: '#0f172a', border: '#64748b', text: '#cbd5e1', badge: 'bg-slate-900 text-slate-300 border-slate-700' }
};

export default function KnowledgeGraphView({ orchestratorResults }) {
  const [filterType, setFilterType] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedElement, setSelectedElement] = useState(null); // Node or Edge
  const [elementType, setElementType] = useState(null); // 'node' or 'edge'

  const rawNodes = orchestratorResults?.correlations?.knowledge_graph?.nodes || [];
  const rawEdges = orchestratorResults?.correlations?.knowledge_graph?.edges || [];

  // Filter nodes according to type and search query
  const filteredRawNodes = useMemo(() => {
    return rawNodes.filter((n) => {
      const label = n.label || n.type || 'Entity';
      const matchesType = filterType === 'ALL' || label === filterType;
      const matchesSearch =
        !searchQuery ||
        (n.name && n.name.toLowerCase().includes(searchQuery.toLowerCase())) ||
        (n.id && n.id.toLowerCase().includes(searchQuery.toLowerCase()));
      return matchesType && matchesSearch;
    });
  }, [rawNodes, filterType, searchQuery]);

  const activeNodeIds = useMemo(() => {
    return new Set(filteredRawNodes.map((n) => n.id));
  }, [filteredRawNodes]);

  // Layout nodes algorithmically in a circular / layered lattice
  const initialNodes = useMemo(() => {
    const total = filteredRawNodes.length;
    if (total === 0) return [];

    const radius = Math.max(220, total * 35);
    const centerX = 400;
    const centerY = 300;

    return filteredRawNodes.map((n, idx) => {
      const angle = (idx / total) * 2 * Math.PI;
      const x = total === 1 ? centerX : centerX + radius * Math.cos(angle);
      const y = total === 1 ? centerY : centerY + radius * Math.sin(angle);
      const label = n.label || n.type || 'Entity';
      const theme = NODE_COLORS[label] || NODE_COLORS.Default;

      return {
        id: String(n.id),
        position: { x, y },
        data: {
          label: (
            <div className="p-2.5 text-left font-mono">
              <div className="flex items-center justify-between gap-2 border-b border-white/10 pb-1 mb-1">
                <span className="text-[10px] font-bold uppercase tracking-wider" style={{ color: theme.border }}>
                  {label}
                </span>
                <span className="text-[9px] text-slate-400 opacity-80">{String(n.id).slice(0, 10)}</span>
              </div>
              <div className="text-xs font-semibold text-slate-100 truncate max-w-[140px]">
                {n.name || n.id}
              </div>
            </div>
          ),
          raw: n
        },
        style: {
          background: theme.bg,
          border: `1.5px solid ${theme.border}`,
          borderRadius: '10px',
          color: theme.text,
          boxShadow: `0 4px 14px 0 ${theme.border}22`,
          minWidth: '150px'
        }
      };
    });
  }, [filteredRawNodes]);

  // Transform edges for React Flow
  const initialEdges = useMemo(() => {
    return rawEdges
      .filter((e) => activeNodeIds.has(e.source || e.source_id) && activeNodeIds.has(e.target || e.target_id))
      .map((e, idx) => {
        const source = String(e.source || e.source_id);
        const target = String(e.target || e.target_id);
        const relType = e.relationship || e.type || 'ASSOCIATED_WITH';

        return {
          id: `edge-${idx}-${source}-${target}`,
          source,
          target,
          label: relType,
          animated: true,
          style: { stroke: '#06b6d4', strokeWidth: 1.5 },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: '#06b6d4'
          },
          labelStyle: { fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace', fontWeight: 600 },
          labelBgStyle: { fill: '#090d16', fillOpacity: 0.85, stroke: '#1e293b', strokeWidth: 0.5 },
          data: { raw: e }
        };
      });
  }, [rawEdges, activeNodeIds]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  // Synchronize state when inputs change
  React.useEffect(() => {
    setNodes(initialNodes);
  }, [initialNodes, setNodes]);

  React.useEffect(() => {
    setEdges(initialEdges);
  }, [initialEdges, setEdges]);

  const onNodeClick = useCallback((event, node) => {
    setSelectedElement(node.data.raw);
    setElementType('node');
  }, []);

  const onEdgeClick = useCallback((event, edge) => {
    setSelectedElement(edge.data.raw);
    setElementType('edge');
  }, []);

  const getNodeIcon = (label) => {
    switch (label) {
      case 'Person':
        return <User className="w-4 h-4 text-emerald-400" />;
      case 'Account':
        return <Share2 className="w-4 h-4 text-cyan-400" />;
      case 'Device':
        return <Smartphone className="w-4 h-4 text-amber-400" />;
      case 'Location':
        return <MapPin className="w-4 h-4 text-rose-400" />;
      case 'Evidence':
        return <FileText className="w-4 h-4 text-purple-400" />;
      case 'Event':
        return <Calendar className="w-4 h-4 text-blue-400" />;
      default:
        return <Server className="w-4 h-4 text-slate-400" />;
    }
  };

  const entityTypes = ['ALL', ...new Set(rawNodes.map((n) => n.label || n.type).filter(Boolean))];

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Share2 className="w-5 h-5 text-cyan-400" />
            Interactive Forensic Knowledge Graph ({rawNodes.length} Nodes, {rawEdges.length} Edges)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Reconstructed relational network of canonical entities and evidence-backed correlation paths.
          </p>
        </div>

        {/* Filters and search */}
        <div className="flex items-center space-x-3 w-full lg:w-auto">
          <div className="relative flex-1 lg:w-56">
            <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-500" />
            <input
              type="text"
              placeholder="Search graph nodes..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none font-mono"
          >
            {entityTypes.map((t) => (
              <option key={t} value={t}>
                {t === 'ALL' ? 'ALL ENTITY TYPES' : t}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Main Graph & Detail Drawer */}
      {rawNodes.length === 0 ? (
        <div className="bg-slate-950/40 border border-dashed border-slate-800 rounded-xl p-12 text-center text-slate-500 text-xs font-mono space-y-2">
          <Share2 className="w-8 h-8 text-slate-600 mx-auto" />
          <p>No knowledge graph entities populated yet.</p>
          <p className="text-[11px] text-slate-600">Run the ForensiQ investigation to reconstruct entity relationships and correlation paths.</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
          {/* React Flow Container */}
          <div className="lg:col-span-3 h-[520px] bg-slate-950 rounded-xl border border-slate-800 overflow-hidden relative shadow-inner">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              onEdgeClick={onEdgeClick}
              fitView
              minZoom={0.2}
              maxZoom={2.5}
            >
              <Background color="#1e293b" gap={18} size={1} />
              <Controls className="bg-slate-900 border-slate-800 fill-slate-300" />
              <MiniMap
                nodeColor={(node) => {
                  const label = node.data?.raw?.label || node.data?.raw?.type || 'Default';
                  return NODE_COLORS[label]?.border || '#06b6d4';
                }}
                maskColor="rgba(15, 23, 42, 0.75)"
                className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden"
              />
            </ReactFlow>

            {/* Instruction pill */}
            <div className="absolute bottom-3 left-3 pointer-events-none bg-slate-900/90 border border-slate-800/80 px-2.5 py-1 rounded text-[10px] font-mono text-slate-400">
              Drag nodes to rearrange • Click node or edge to inspect evidence provenance
            </div>
          </div>

          {/* Inspector Drawer */}
          <div className="lg:col-span-1 bg-slate-950 border border-slate-800 rounded-xl p-4 font-mono text-xs flex flex-col justify-between">
            {selectedElement ? (
              <div className="space-y-4 overflow-y-auto max-h-[500px]">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <div className="flex items-center space-x-2">
                    {elementType === 'node' ? (
                      getNodeIcon(selectedElement.label || selectedElement.type)
                    ) : (
                      <Share2 className="w-4 h-4 text-cyan-400" />
                    )}
                    <span className="font-bold text-slate-100 uppercase">
                      {elementType === 'node' ? 'Entity Inspection' : 'Relationship Inspection'}
                    </span>
                  </div>
                  <button
                    onClick={() => setSelectedElement(null)}
                    className="p-1 text-slate-500 hover:text-slate-300"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>

                {elementType === 'node' ? (
                  <div className="space-y-3">
                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Canonical Name</span>
                      <span className="text-cyan-300 font-bold text-sm">{selectedElement.name || selectedElement.id}</span>
                    </div>

                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Entity Type</span>
                      <span className={`inline-block px-2 py-0.5 rounded text-[10px] border ${NODE_COLORS[selectedElement.label || selectedElement.type]?.badge || NODE_COLORS.Default.badge}`}>
                        {selectedElement.label || selectedElement.type || 'Entity'}
                      </span>
                    </div>

                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Entity ID</span>
                      <span className="text-slate-400 text-[11px] break-all">{selectedElement.id}</span>
                    </div>

                    {selectedElement.properties && Object.keys(selectedElement.properties).length > 0 && (
                      <div>
                        <span className="text-[10px] text-slate-500 block uppercase mb-1">Properties & Attributes</span>
                        <div className="bg-slate-900 p-2.5 rounded border border-slate-800 text-[11px] text-slate-300 space-y-1">
                          {Object.entries(selectedElement.properties).map(([k, v]) => (
                            <div key={k} className="flex justify-between border-b border-slate-800/50 pb-0.5">
                              <span className="text-slate-400">{k}:</span>
                              <span className="text-slate-200 font-bold">{String(v)}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {selectedElement.source_evidence && (
                      <div>
                        <span className="text-[10px] text-slate-500 block uppercase mb-1">Source Artifact</span>
                        <span className="px-2 py-1 bg-purple-950/60 border border-purple-800 text-purple-300 rounded block text-[11px]">
                          {selectedElement.source_evidence}
                        </span>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div>
                      <span className="text-[10px] text-slate-500 block uppercase">Relationship</span>
                      <span className="text-cyan-400 font-bold text-sm">{selectedElement.relationship || selectedElement.type}</span>
                    </div>

                    <div className="grid grid-cols-2 gap-2 text-[11px]">
                      <div className="bg-slate-900 p-2 rounded border border-slate-800">
                        <span className="text-slate-500 block text-[9px] uppercase">Source</span>
                        <span className="text-slate-200 font-bold truncate block">{selectedElement.source || selectedElement.source_id}</span>
                      </div>
                      <div className="bg-slate-900 p-2 rounded border border-slate-800">
                        <span className="text-slate-500 block text-[9px] uppercase">Target</span>
                        <span className="text-slate-200 font-bold truncate block">{selectedElement.target || selectedElement.target_id}</span>
                      </div>
                    </div>

                    {selectedElement.supporting_evidence && (
                      <div>
                        <span className="text-[10px] text-slate-500 block uppercase mb-1">Supporting Forensic Artifacts</span>
                        <div className="space-y-1">
                          {(Array.isArray(selectedElement.supporting_evidence) ? selectedElement.supporting_evidence : [selectedElement.supporting_evidence]).map((ev, i) => (
                            <span key={i} className="px-2 py-1 bg-purple-950/60 border border-purple-800 text-purple-300 rounded block text-[11px]">
                              {typeof ev === 'object' ? (ev.file_name || JSON.stringify(ev)) : String(ev)}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {selectedElement.properties && (
                      <div>
                        <span className="text-[10px] text-slate-500 block uppercase mb-1">Relationship Properties</span>
                        <pre className="bg-slate-900 p-2 rounded border border-slate-800 text-[10px] text-slate-300 whitespace-pre-wrap">
                          {JSON.stringify(selectedElement.properties, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-center p-6 text-slate-500 space-y-2">
                <Info className="w-8 h-8 text-slate-600" />
                <p className="font-bold text-slate-400">Node & Edge Inspector</p>
                <p className="text-[11px] text-slate-600 font-sans">
                  Select any entity or connection in the graph to inspect its properties and supporting forensic evidence.
                </p>
              </div>
            )}

            {/* Quick Summary Pill */}
            <div className="pt-3 border-t border-slate-800 text-[10px] text-slate-500 flex justify-between">
              <span>Visible Entities: <strong className="text-slate-300">{filteredRawNodes.length}</strong></span>
              <span>Connections: <strong className="text-slate-300">{initialEdges.length}</strong></span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
