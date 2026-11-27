import React, { useState, useMemo, useCallback, useEffect } from 'react';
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
  X,
  PlusCircle,
  Minimize2,
  Layers,
  HelpCircle,
  Tag,
  CheckCircle2
} from 'lucide-react';
import { fetchCaseRelationships } from '../services/api';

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

export default function KnowledgeGraphView({ orchestratorResults, activeCase }) {
  const [filterType, setFilterType] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedElement, setSelectedElement] = useState(null); // Node or Edge
  const [elementType, setElementType] = useState(null); // 'node' or 'edge'
  const [isExpanding, setIsExpanding] = useState(false);
  const [expandedNodesCount, setExpandedNodesCount] = useState(0);

  // Dynamic graph state initialized from orchestrator results
  const baseRawNodes = orchestratorResults?.correlations?.knowledge_graph?.nodes || [];
  const baseRawEdges = orchestratorResults?.correlations?.knowledge_graph?.edges || [];
  const totalEntitiesInCase = orchestratorResults?.correlations?.knowledge_graph?.total_entities_in_case || baseRawNodes.length;
  const totalRelationshipsInCase = orchestratorResults?.correlations?.knowledge_graph?.total_relationships_in_case || baseRawEdges.length;
  const isSampled = orchestratorResults?.correlations?.knowledge_graph?.is_sampled || false;

  const [activeNodesList, setActiveNodesList] = useState(baseRawNodes);
  const [activeEdgesList, setActiveEdgesList] = useState(baseRawEdges);

  // Sync when case or orchestratorResults change
  useEffect(() => {
    setActiveNodesList(baseRawNodes);
    setActiveEdgesList(baseRawEdges);
    setExpandedNodesCount(0);
  }, [orchestratorResults]);

  // Filter nodes according to type and search query
  const filteredRawNodes = useMemo(() => {
    return activeNodesList.filter((n) => {
      const label = n.label || n.type || 'Entity';
      const matchesType = filterType === 'ALL' || label.toUpperCase() === filterType.toUpperCase();
      const matchesSearch =
        !searchQuery ||
        (n.name && n.name.toLowerCase().includes(searchQuery.toLowerCase())) ||
        (n.id && n.id.toLowerCase().includes(searchQuery.toLowerCase()));
      return matchesType && matchesSearch;
    });
  }, [activeNodesList, filterType, searchQuery]);

  const activeNodeIds = useMemo(() => {
    return new Set(filteredRawNodes.map((n) => String(n.id)));
  }, [filteredRawNodes]);

  // Layout nodes algorithmically in a circular / layered lattice
  const initialNodes = useMemo(() => {
    const total = filteredRawNodes.length;
    if (total === 0) return [];

    const radius = Math.max(240, total * 30);
    const centerX = 450;
    const centerY = 350;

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
    return activeEdgesList
      .filter((e) => activeNodeIds.has(String(e.source || e.source_id)) && activeNodeIds.has(String(e.target || e.target_id)))
      .map((e, idx) => {
        const source = String(e.source || e.source_id);
        const target = String(e.target || e.target_id);
        const relType = e.relationship || e.relationship_type || e.type || 'ASSOCIATED_WITH';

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
  }, [activeEdgesList, activeNodeIds]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  // Synchronize state when inputs change
  useEffect(() => {
    setNodes(initialNodes);
  }, [initialNodes, setNodes]);

  useEffect(() => {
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

  // Incremental node expansion handler
  const handleExpandSelectedNode = async () => {
    if (!selectedElement || elementType !== 'node' || !activeCase?.id) return;
    setIsExpanding(true);

    try {
      const entityId = selectedElement.id;
      // Fetch 1st hop connections from server-side paginated API
      const relData = await fetchCaseRelationships(activeCase.id, {
        limit: 25,
        search: entityId
      });

      if (relData?.items && relData.items.length > 0) {
        const newNodesMap = new Map(activeNodesList.map(n => [String(n.id), n]));
        const newEdgesMap = new Map(activeEdgesList.map(e => [`${e.source || e.source_id}_${e.target || e.target_id}_${e.relationship || e.relationship_type}`, e]));
        let addedCount = 0;

        for (const rel of relData.items) {
          const srcId = String(rel.source || rel.source_entity_id);
          const tgtId = String(rel.target || rel.target_entity_id);

          // Add source entity if missing
          if (!newNodesMap.has(srcId)) {
            newNodesMap.set(srcId, {
              id: srcId,
              label: rel.source_details?.type || 'Entity',
              name: rel.source_details?.name || srcId,
              properties: {}
            });
            addedCount++;
          }

          // Add target entity if missing
          if (!newNodesMap.has(tgtId)) {
            newNodesMap.set(tgtId, {
              id: tgtId,
              label: rel.target_details?.type || 'Entity',
              name: rel.target_details?.name || tgtId,
              properties: {}
            });
            addedCount++;
          }

          // Add edge if missing
          const edgeKey = `${srcId}_${tgtId}_${rel.relationship_type || rel.relationship}`;
          if (!newEdgesMap.has(edgeKey)) {
            newEdgesMap.set(edgeKey, {
              source: srcId,
              target: tgtId,
              relationship: rel.relationship_type || rel.relationship,
              confidence: rel.confidence || 0.90,
              supporting_evidence: rel.properties?.supporting_evidence || []
            });
          }
        }

        setActiveNodesList(Array.from(newNodesMap.values()));
        setActiveEdgesList(Array.from(newEdgesMap.values()));
        setExpandedNodesCount(prev => prev + addedCount);
      }
    } catch (err) {
      console.error('Failed to expand node neighbors:', err);
    } finally {
      setIsExpanding(false);
    }
  };

  const handleResetGraph = () => {
    setActiveNodesList(baseRawNodes);
    setActiveEdgesList(baseRawEdges);
    setExpandedNodesCount(0);
    setSelectedElement(null);
  };

  return (
    <div className="space-y-4 max-w-7xl mx-auto flex flex-col h-[calc(100vh-8.5rem)]">
      {/* 1. Header Toolbar with Plain-Language Guidance */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 p-3.5 rounded-xl shadow-sm shrink-0">
        <div className="flex items-center space-x-3">
          <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800/80 text-cyan-400">
            <Share2 className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <h2 className="text-sm font-bold text-slate-100 font-sans tracking-wide">
                Investigation Knowledge Graph & Indicator Fusion
              </h2>
              {isSampled && (
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950 text-amber-400 border border-amber-800">
                  SAMPLED VIEW (250 NODES / 500 EDGES)
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400 font-sans">
              Advanced visualization â€¢ Click any entity or connection to inspect plain-English context without database jargon
            </p>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search entity..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded pl-8 pr-3 py-1.5 text-xs text-slate-200 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500 w-44"
            />
          </div>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Categories</option>
            <option value="ACCOUNT">Accounts</option>
            <option value="DEVICE">Devices</option>
            <option value="PERSON">Persons</option>
            <option value="IP_ADDRESS">IP Addresses</option>
            <option value="LOCATION">Locations</option>
            <option value="EVIDENCE">Evidence Files</option>
          </select>

          <button
            onClick={handleResetGraph}
            title="Reset to initial sampled graph"
            className="p-1.5 bg-slate-950 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 rounded transition-colors text-xs font-mono flex items-center gap-1"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>RESET</span>
          </button>
        </div>
      </div>

      {/* 2. Main Graph Viewport */}
      <div className="flex-1 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden relative shadow-inner">
        {filteredRawNodes.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-3">
            <Share2 className="w-12 h-12 text-slate-700 animate-pulse" />
            <h3 className="text-sm font-bold text-slate-400 font-sans uppercase">No Matching Entities in Visible Subgraph</h3>
            <p className="text-xs text-slate-500 max-w-md font-sans">
              No entity nodes match the query '{searchQuery}'. Try resetting search or explore the complete dataset via the paginated relationships API.
            </p>
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={onNodeClick}
            onEdgeClick={onEdgeClick}
            fitView
            minZoom={0.1}
            maxZoom={2.5}
            defaultEdgeOptions={{ animated: true }}
          >
            <Background color="#1e293b" gap={24} size={1} />
            <Controls className="bg-slate-900 border-slate-800 fill-slate-400" />
            <MiniMap
              nodeColor={(node) => {
                const label = node.data?.raw?.label || node.data?.raw?.type || 'Default';
                return NODE_COLORS[label]?.border || '#64748b';
              }}
              maskColor="rgba(15, 23, 42, 0.75)"
              className="bg-slate-950 border border-slate-800 rounded"
            />
          </ReactFlow>
        )}
      </div>

      {/* 3. Plain-English Entity / Relationship Explainer Drawer */}
      {selectedElement && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <div className="flex items-center space-x-2">
              <Info className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-slate-200 font-sans tracking-wide">
                {elementType === 'node' ? 'What This Entity Represents' : 'Relationship Context & Provenance'}
              </h3>
            </div>

            <div className="flex items-center space-x-2">
              {elementType === 'node' && (
                <button
                  onClick={handleExpandSelectedNode}
                  disabled={isExpanding}
                  className="flex items-center space-x-1.5 px-2.5 py-1 bg-cyan-950 hover:bg-cyan-900 text-cyan-300 text-xs font-mono rounded border border-cyan-800 disabled:opacity-50 transition-colors"
                >
                  <PlusCircle className={`w-3.5 h-3.5 ${isExpanding ? 'animate-spin' : ''}`} />
                  <span>{isExpanding ? 'EXPANDING...' : 'EXPAND CONNECTED NODES'}</span>
                </button>
              )}
              <button
                onClick={() => setSelectedElement(null)}
                className="text-slate-400 hover:text-slate-200 p-1"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {elementType === 'node' ? (
            <div className="space-y-3 text-xs font-sans">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Extracted Identifier:</span>
                  <span className="text-cyan-300 font-bold text-sm block truncate">{selectedElement.name || selectedElement.id}</span>
                </div>
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Detected Category:</span>
                  <span className="text-slate-200 font-bold block">{selectedElement.label || selectedElement.type || 'Entity'}</span>
                </div>
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Graph Expansion:</span>
                  <span className="text-emerald-400 font-bold block">
                    {expandedNodesCount > 0 ? `+${expandedNodesCount} Nodes Discovered` : 'Ready for expansion'}
                  </span>
                </div>
              </div>

              {/* Honest Context & Meaning Box */}
              <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 space-y-1">
                <span className="text-cyan-400 font-mono font-bold text-[10px] uppercase block">Investigative Meaning & Caution:</span>
                <p className="text-slate-300 text-[11px] leading-relaxed">
                  This identifier was extracted from the evidence. In the CASE-003 benchmark, entity extraction precision was 16.90%. Unless verified by cross-referencing log files (e.g. <code className="text-cyan-400">auth.log</code> or <code className="text-cyan-400">.bash_history</code>), its real-world identity and investigative significance should be treated as unverified.
                </p>
              </div>
            </div>
          ) : (
            <div className="space-y-3 text-xs font-sans">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Connection Type:</span>
                  <span className="text-cyan-400 font-bold text-sm block">{selectedElement.relationship || selectedElement.relationship_type}</span>
                </div>
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Endpoints:</span>
                  <span className="text-slate-200 font-mono text-[11px] block truncate">{selectedElement.source} â†’ {selectedElement.target}</span>
                </div>
                <div className="bg-slate-900 p-2.5 rounded border border-slate-800 space-y-0.5">
                  <span className="text-[10px] text-slate-500 uppercase font-mono block">Classification:</span>
                  <span className={`font-bold block ${
                    selectedElement.classification === 'OBSERVED' ? 'text-emerald-400' :
                    selectedElement.classification === 'INFERRED' ? 'text-cyan-400' : 'text-purple-300'
                  }`}>
                    {selectedElement.classification || (selectedElement.verification_status ? 'Verified Forensic Relationship' : 'Co-occurrence Link')}
                  </span>
                </div>
              </div>

              {/* Source Evidence & Provenance Details */}
              {(selectedElement.evidence_source || selectedElement.description) && (
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-cyan-400 font-mono font-bold text-[10px] uppercase">
                      Evidence Provenance & Verification
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 font-mono font-bold">
                      {selectedElement.verification_status || 'VERIFIED'}
                    </span>
                  </div>
                  {selectedElement.evidence_source && (
                    <div className="text-[11px] font-mono text-slate-400">
                      Source Artifact: <strong className="text-slate-200">{selectedElement.evidence_source}</strong>
                    </div>
                  )}
                  {selectedElement.description && (
                    <p className="text-slate-300 text-xs font-sans leading-relaxed">
                      {selectedElement.description}
                    </p>
                  )}
                </div>
              )}

              <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 space-y-1">
                <span className="text-amber-400 font-mono font-bold text-[10px] uppercase block">Forensic Distinction (Provenance vs Proof):</span>
                <p className="text-slate-300 text-[11px] leading-relaxed">
                  {selectedElement.classification === 'OBSERVED'
                    ? 'This relationship was directly observed within structured system configuration or authentication logs.'
                    : selectedElement.classification === 'INFERRED'
                    ? 'This relationship was inferred by correlating dual-source forensic evidence (e.g. command history cross-referenced with hosts resolution or sudo audit logs).'
                    : 'This link represents that both entities appeared within the same evidence file or task context. In digital forensics, co-occurrence does not constitute proof of conspiracy, ownership, or causation.'}
                </p>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
