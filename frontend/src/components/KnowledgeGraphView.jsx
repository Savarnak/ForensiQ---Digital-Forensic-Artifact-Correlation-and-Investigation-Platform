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
  Search,
  RefreshCw,
  LayoutGrid,
  Compass,
  Table2
} from 'lucide-react';
import { fetchCaseEntities, fetchCaseRelationships } from '../services/api';
import {
  getCanonicalEntityType,
  getEntityMeta,
  getCompactNodeLabel,
  getRelationshipMeta,
  edgeMatchesCategory,
  nodeMatchesCategory
} from '../utils/knowledgeGraphMetadata';
import { EntityIcon } from './KnowledgeGraphIcons';
import KnowledgeGraphOverviewMode from './KnowledgeGraphOverviewMode';
import ActivityConnectionsPanel from './ActivityConnectionsPanel';
import KnowledgeGraphEvidenceMode from './KnowledgeGraphEvidenceMode';
import KnowledgeGraphExplainerPanel from './KnowledgeGraphExplainerPanel';

const CLUSTER_ORDER = ['USER', 'NETWORK', 'COMMAND', 'SYSTEM', 'FILESYSTEM'];

/**
 * Computes spacious domain-grouped node coordinates so related entity clusters stay
 * together with zero bounding-box overlap across 80+ nodes.
 */
function computeDomainClusterPositions(rawNodes, degreeMap) {
  const buckets = {
    USER: [],
    NETWORK: [],
    COMMAND: [],
    SYSTEM: [],
    FILESYSTEM: []
  };

  for (const n of rawNodes) {
    const meta = getEntityMeta(n);
    const domain = buckets[meta.domain] ? meta.domain : 'SYSTEM';
    buckets[domain].push(n);
  }

  for (const domain of CLUSTER_ORDER) {
    buckets[domain].sort((a, b) => (degreeMap[String(b.id)] || 0) - (degreeMap[String(a.id)] || 0));
  }

  // Non-overlapping cluster origins arranged cleanly around the central hub
  const clusterConfigs = {
    USER: { originX: 40, originY: 40, cols: 3, colGap: 235, rowGap: 108 },
    NETWORK: { originX: 820, originY: 40, cols: 3, colGap: 235, rowGap: 108 },
    SYSTEM: { originX: 1580, originY: 40, cols: 3, colGap: 235, rowGap: 108 },
    COMMAND: { originX: 40, originY: 500, cols: 4, colGap: 245, rowGap: 108 },
    FILESYSTEM: { originX: 1080, originY: 500, cols: 5, colGap: 245, rowGap: 108 },
  };

  const positions = {};
  for (const domain of CLUSTER_ORDER) {
    const cfg = clusterConfigs[domain];
    buckets[domain].forEach((n, idx) => {
      const col = idx % cfg.cols;
      const row = Math.floor(idx / cfg.cols);
      positions[String(n.id)] = {
        x: cfg.originX + col * cfg.colGap,
        y: cfg.originY + row * cfg.rowGap,
      };
    });
  }
  return positions;
}

export default function KnowledgeGraphView({ orchestratorResults, activeCase, isTechnicalView = false, onOpenEvidence }) {
  const [graphDomain, setGraphDomain] = useState('entities'); // 'entities' | 'activities'
  const [viewMode, setViewMode] = useState('overview'); // 'overview' (default) | 'explore' | 'evidence'
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');
  const [classificationFilter, setClassificationFilter] = useState('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedElement, setSelectedElement] = useState(null);
  const [elementType, setElementType] = useState(null); // 'node' | 'edge'
  const [isExpanding, setIsExpanding] = useState(false);
  const [expandedNodesCount, setExpandedNodesCount] = useState(0);

  // Dynamic graph state initialized directly from live orchestrator backend data
  const baseRawNodes = orchestratorResults?.correlations?.knowledge_graph?.nodes || [];
  const baseRawEdges = orchestratorResults?.correlations?.knowledge_graph?.edges || [];
  const totalEntitiesInCase =
    orchestratorResults?.correlations?.knowledge_graph?.total_entities_in_case ?? baseRawNodes.length;
  const totalRelationshipsInCase =
    orchestratorResults?.correlations?.knowledge_graph?.total_relationships_in_case ?? baseRawEdges.length;
  const isSampled = orchestratorResults?.correlations?.knowledge_graph?.is_sampled || false;

  const [activeNodesList, setActiveNodesList] = useState(baseRawNodes);
  const [activeEdgesList, setActiveEdgesList] = useState(baseRawEdges);

  useEffect(() => {
    setGraphDomain('entities');
    setActiveNodesList(baseRawNodes);
    setActiveEdgesList(baseRawEdges);
    setExpandedNodesCount(0);
    setSelectedElement(null);
    setElementType(null);
    setSelectedCategory('ALL');
    setFilterType('ALL');
    setClassificationFilter('ALL');
    setSearchQuery('');
  }, [activeCase?.id, orchestratorResults]);

  const handleLoadFullGraph = async () => {
    if (!activeCase?.id) return;
    setIsExpanding(true);
    try {
      const [entData, relData] = await Promise.all([
        fetchCaseEntities(activeCase.id, { page: 1, limit: 500 }),
        fetchCaseRelationships(activeCase.id, { page: 1, limit: 500 }),
      ]);
      const fullNodes = (entData?.items || []).map((ent) => ({
        id: ent.identifier || ent.id,
        label: String(ent.entity_type || 'Entity').toLowerCase(),
        entity_type: ent.entity_type || 'ENTITY',
        name: ent.name || ent.identifier || ent.id,
        properties: ent.properties || {},
      }));
      const fullEdges = (relData?.items || []).map((rel) => ({
        id: rel.id,
        source: String(rel.source || rel.source_entity_id),
        target: String(rel.target || rel.target_entity_id),
        relationship: rel.relationship_type || rel.relationship,
        relationship_type: rel.relationship_type || rel.relationship,
        classification: rel.classification || rel.properties?.classification || 'OBSERVED',
        category: rel.category || rel.properties?.category,
        evidence_source: rel.evidence_source || rel.properties?.evidence_source || rel.properties?.source_artifact,
        source_artifact: rel.source_artifact || rel.properties?.source_artifact,
        source_line_reference: rel.source_line_reference || rel.properties?.source_line_reference,
        timestamp: rel.timestamp || rel.properties?.timestamp,
        confidence: rel.confidence ?? 0.9,
        confidence_level: rel.confidence_level || rel.properties?.confidence_level,
        description: rel.description || rel.properties?.description,
        derivation_method: rel.derivation_method || rel.properties?.derivation_method,
        verification_status: rel.verification_status || rel.properties?.verification_status,
        supporting_evidence: rel.properties?.supporting_evidence || [],
        supporting_evidence_ids: rel.properties?.supporting_evidence_ids || [],
      }));
      if (fullNodes.length > 0) setActiveNodesList(fullNodes);
      if (fullEdges.length > 0) setActiveEdgesList(fullEdges);
    } catch (err) {
      console.error('Failed to load full graph:', err);
    } finally {
      setIsExpanding(false);
    }
  };

  // Real summary counts derived strictly from active backend records
  const summaryStats = useMemo(() => {
    const observedCount = activeEdgesList.filter(
      (e) => String(e.classification || 'OBSERVED').toUpperCase() === 'OBSERVED'
    ).length;
    const inferredCount = activeEdgesList.filter(
      (e) => String(e.classification || '').toUpperCase() === 'INFERRED'
    ).length;
    return {
      entitiesCount: activeNodesList.length > baseRawNodes.length ? activeNodesList.length : totalEntitiesInCase,
      relationshipsCount: activeEdgesList.length > baseRawEdges.length ? activeEdgesList.length : totalRelationshipsInCase,
      observedCount,
      inferredCount,
    };
  }, [activeNodesList.length, activeEdgesList, baseRawNodes.length, baseRawEdges.length, totalEntitiesInCase, totalRelationshipsInCase]);

  const nodesById = useMemo(() => {
    const map = {};
    for (const n of activeNodesList) {
      map[String(n.id)] = n;
    }
    return map;
  }, [activeNodesList]);

  // Filter nodes consistently across Overview, Explore, and Evidence
  const filteredRawNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activeNodesList.filter((n) => {
      const ctype = getCanonicalEntityType(n);
      const matchesType = filterType === 'ALL' || ctype === filterType.toUpperCase();
      const matchesCat = nodeMatchesCategory(n, selectedCategory, activeEdgesList);
      const eMeta = getEntityMeta(n);
      const matchesSearch =
        !q ||
        (n.name && n.name.toLowerCase().includes(q)) ||
        (n.id && String(n.id).toLowerCase().includes(q)) ||
        (n.source_artifact && String(n.source_artifact).toLowerCase().includes(q)) ||
        eMeta.friendlyLabel.toLowerCase().includes(q);
      return matchesType && matchesCat && matchesSearch;
    });
  }, [activeNodesList, activeEdgesList, filterType, selectedCategory, searchQuery]);

  const activeNodeIds = useMemo(
    () => new Set(filteredRawNodes.map((n) => String(n.id))),
    [filteredRawNodes]
  );

  // Filter edges consistently across Overview, Explore, and Evidence
  const filteredRawEdges = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activeEdgesList.filter((e) => {
      const s = String(e.source || e.source_id);
      const t = String(e.target || e.target_id);
      const cls = String(e.classification || '').toUpperCase();
      const matchesClass = classificationFilter === 'ALL' || cls === classificationFilter;
      const matchesCat = edgeMatchesCategory(e, selectedCategory);

      if (q) {
        const rMeta = getRelationshipMeta(e);
        const edgeMatchesSearch =
          s.toLowerCase().includes(q) ||
          t.toLowerCase().includes(q) ||
          rMeta.rtype.toLowerCase().includes(q) ||
          rMeta.friendlyLabel.toLowerCase().includes(q) ||
          String(e.evidence_source || '').toLowerCase().includes(q);
        return (activeNodeIds.has(s) && activeNodeIds.has(t) && matchesClass && matchesCat) || (edgeMatchesSearch && matchesClass && matchesCat);
      }
      return activeNodeIds.has(s) && activeNodeIds.has(t) && matchesClass && matchesCat;
    });
  }, [activeEdgesList, activeNodeIds, classificationFilter, selectedCategory, searchQuery]);

  const degreeMap = useMemo(() => {
    const counts = {};
    for (const e of activeEdgesList) {
      const s = String(e.source || e.source_id || '');
      const t = String(e.target || e.target_id || '');
      if (s) counts[s] = (counts[s] || 0) + 1;
      if (t) counts[t] = (counts[t] || 0) + 1;
    }
    return counts;
  }, [activeEdgesList]);

  // Focused node / neighbor IDs when a node or edge is selected in Explore
  const adjacentHighlightIds = useMemo(() => {
    if (!selectedElement) return null;
    const set = new Set();
    if (elementType === 'node') {
      const selId = String(selectedElement.id);
      set.add(selId);
      for (const e of filteredRawEdges) {
        const s = String(e.source || e.source_id);
        const t = String(e.target || e.target_id);
        if (s === selId) set.add(t);
        if (t === selId) set.add(s);
      }
    } else if (elementType === 'edge') {
      set.add(String(selectedElement.source || selectedElement.source_id));
      set.add(String(selectedElement.target || selectedElement.target_id));
    }
    return set;
  }, [selectedElement, elementType, filteredRawEdges]);

  // Layout nodes for Explore mode (domain clusters, zero overlap)
  const initialNodes = useMemo(() => {
    if (filteredRawNodes.length === 0) return [];
    const positions = computeDomainClusterPositions(filteredRawNodes, degreeMap);

    return filteredRawNodes.map((n) => {
      const idStr = String(n.id);
      const eMeta = getEntityMeta(n);
      const canonicalType = getCanonicalEntityType(n);
      const deg = degreeMap[idStr] || 0;
      const isSelected = elementType === 'node' && selectedElement && String(selectedElement.id) === idStr;
      const isDimmed = adjacentHighlightIds && !adjacentHighlightIds.has(idStr);

      return {
        id: idStr,
        position: positions[idStr] || { x: 0, y: 0 },
        data: {
          label: (
            <div className="p-2 text-left font-sans" title={`${eMeta.friendlyLabel} (${canonicalType}): ${n.name || idStr}`}>
              <div className="flex items-center justify-between gap-2 border-b border-white/10 pb-1 mb-1">
                <span className="inline-flex items-center gap-1 text-[9px] font-bold uppercase tracking-wider truncate" style={{ color: eMeta.nodeBorder }}>
                  <EntityIcon iconKey={eMeta.iconKey} className="w-3 h-3 shrink-0" />
                  <span className="truncate">{eMeta.friendlyLabel}</span>
                </span>
                <span className="text-[9px] font-mono text-slate-400 shrink-0">
                  {deg}
                </span>
              </div>
              <div className="text-xs font-semibold text-slate-100 truncate max-w-[168px] font-mono">
                {getCompactNodeLabel(n)}
              </div>
            </div>
          ),
          raw: n,
        },
        style: {
          background: eMeta.nodeBg,
          border: isSelected ? '2px solid #22d3ee' : `1.5px solid ${eMeta.nodeBorder}`,
          borderRadius: '10px',
          color: eMeta.nodeText,
          boxShadow: isSelected
            ? '0 0 0 3px rgba(34, 211, 238, 0.25), 0 8px 20px rgba(0, 0, 0, 0.5)'
            : `0 4px 12px 0 ${eMeta.nodeBorder}22`,
          minWidth: '192px',
          opacity: isDimmed ? 0.35 : 1,
          transition: 'opacity 150ms ease, border-color 150ms ease',
        },
      };
    });
  }, [filteredRawNodes, degreeMap, elementType, selectedElement, adjacentHighlightIds]);

  // Transform edges for Explore mode (solid OBSERVED, dashed INFERRED, restrained failed-auth accent)
  const initialEdges = useMemo(() => {
    return filteredRawEdges
      .filter((e) => {
        const s = String(e.source || e.source_id);
        const t = String(e.target || e.target_id);
        return activeNodeIds.has(s) && activeNodeIds.has(t);
      })
      .map((e, idx) => {
        const source = String(e.source || e.source_id);
        const target = String(e.target || e.target_id);
        const rMeta = getRelationshipMeta(e);
        const isObserved = e.classification === 'OBSERVED';
        const isInferred = e.classification === 'INFERRED';
        const edgeColor = rMeta.restrainedHighlight
          ? '#f59e0b'
          : isObserved
          ? '#10b981'
          : isInferred
          ? '#06b6d4'
          : '#64748b';

        const isSelectedEdge =
          elementType === 'edge' &&
          selectedElement &&
          String(selectedElement.source) === source &&
          String(selectedElement.target) === target &&
          String(selectedElement.relationship_type || selectedElement.relationship) === rMeta.rtype;

        const connectsSelectedNode =
          elementType === 'node' &&
          selectedElement &&
          (source === String(selectedElement.id) || target === String(selectedElement.id));

        const showLabel = isSelectedEdge || connectsSelectedNode || isInferred || rMeta.restrainedHighlight || filteredRawEdges.length <= 25;
        const isDimmed = selectedElement && !isSelectedEdge && !connectsSelectedNode;

        return {
          id: `edge-${idx}-${source}-${target}-${rMeta.rtype}`,
          source,
          target,
          label: showLabel ? rMeta.shortLabel : undefined,
          animated: isInferred,
          style: {
            stroke: isSelectedEdge ? '#22d3ee' : edgeColor,
            strokeWidth: isSelectedEdge ? 2.5 : isInferred || rMeta.restrainedHighlight ? 2 : 1.4,
            strokeDasharray: isInferred ? '6 4' : undefined,
            opacity: isDimmed ? 0.18 : 0.9,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 13,
            height: 13,
            color: isSelectedEdge ? '#22d3ee' : edgeColor,
          },
          labelStyle: { fill: '#e2e8f0', fontSize: 10, fontFamily: 'sans-serif', fontWeight: 600 },
          labelBgStyle: { fill: '#090d16', fillOpacity: 0.92, stroke: '#1e293b', strokeWidth: 0.5 },
          data: { raw: e },
        };
      });
  }, [filteredRawEdges, activeNodeIds, elementType, selectedElement]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  useEffect(() => {
    setNodes(initialNodes);
  }, [initialNodes, setNodes]);

  useEffect(() => {
    setEdges(initialEdges);
  }, [initialEdges, setEdges]);

  const handleSelectElement = useCallback((el, type) => {
    setSelectedElement(el);
    setElementType(type);
  }, []);

  const onNodeClick = useCallback((event, node) => {
    handleSelectElement(node.data.raw, 'node');
  }, [handleSelectElement]);

  const onEdgeClick = useCallback((event, edge) => {
    handleSelectElement(edge.data.raw, 'edge');
  }, [handleSelectElement]);

  // Incremental node expansion handler reusing existing paginated relationships API
  const handleExpandSelectedNode = async () => {
    if (!selectedElement || elementType !== 'node' || !activeCase?.id) return;
    setIsExpanding(true);

    try {
      const entityId = selectedElement.id;
      const relData = await fetchCaseRelationships(activeCase.id, {
        limit: 25,
        search: entityId,
      });

      if (relData?.items && relData.items.length > 0) {
        const newNodesMap = new Map(activeNodesList.map((n) => [String(n.id), n]));
        const newEdgesMap = new Map(
          activeEdgesList.map((e) => [
            `${e.source || e.source_id}_${e.target || e.target_id}_${e.relationship || e.relationship_type}`,
            e,
          ])
        );
        let addedCount = 0;

        for (const rel of relData.items) {
          const srcId = String(rel.source || rel.source_entity_id);
          const tgtId = String(rel.target || rel.target_entity_id);

          if (!newNodesMap.has(srcId)) {
            newNodesMap.set(srcId, {
              id: srcId,
              label: rel.source_details?.type || 'Entity',
              entity_type: rel.source_details?.type || 'ENTITY',
              name: rel.source_details?.name || srcId,
              source_artifact: rel.source_details?.source_artifact || rel.source_artifact,
              line_reference: rel.source_details?.line_reference || rel.source_line_reference,
              properties: {},
            });
            addedCount++;
          }

          if (!newNodesMap.has(tgtId)) {
            newNodesMap.set(tgtId, {
              id: tgtId,
              label: rel.target_details?.type || 'Entity',
              entity_type: rel.target_details?.type || 'ENTITY',
              name: rel.target_details?.name || tgtId,
              source_artifact: rel.target_details?.source_artifact || rel.source_artifact,
              line_reference: rel.target_details?.line_reference || rel.source_line_reference,
              properties: {},
            });
            addedCount++;
          }

          const edgeKey = `${srcId}_${tgtId}_${rel.relationship_type || rel.relationship}`;
          if (!newEdgesMap.has(edgeKey)) {
            newEdgesMap.set(edgeKey, {
              id: rel.id,
              source: srcId,
              target: tgtId,
              relationship: rel.relationship_type || rel.relationship,
              relationship_type: rel.relationship_type || rel.relationship,
              classification: rel.classification || rel.properties?.classification,
              category: rel.category || rel.properties?.category,
              evidence_source: rel.evidence_source || rel.properties?.evidence_source,
              source_artifact: rel.source_artifact || rel.properties?.source_artifact,
              source_line_reference: rel.source_line_reference || rel.properties?.source_line_reference,
              timestamp: rel.timestamp || rel.properties?.timestamp,
              timestamp_raw: rel.timestamp_raw || rel.properties?.timestamp_raw,
              confidence: rel.confidence || 0.9,
              confidence_level: rel.confidence_level || rel.properties?.confidence_level,
              description: rel.description || rel.properties?.description,
              derivation_method: rel.derivation_method || rel.properties?.derivation_method,
              verification_status: rel.verification_status || rel.properties?.verification_status,
              supporting_evidence: rel.properties?.supporting_evidence || [],
            });
          }
        }

        setActiveNodesList(Array.from(newNodesMap.values()));
        setActiveEdgesList(Array.from(newEdgesMap.values()));
        setExpandedNodesCount((prev) => prev + addedCount);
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
    setSelectedCategory('ALL');
    setFilterType('ALL');
    setClassificationFilter('ALL');
    setSearchQuery('');
    setExpandedNodesCount(0);
    setSelectedElement(null);
    setElementType(null);
  };

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      {/* 1. Top Header, Summary Strip & Viewing Modes */}
      <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl shadow-sm space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center space-x-3 min-w-0">
            <div className="bg-cyan-950 p-2 rounded-lg border border-cyan-800/80 text-cyan-400 shrink-0">
              <Share2 className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-bold text-slate-100 font-sans tracking-wide">
                  Investigation Knowledge Graph &amp; Entity Correlation
                </h2>
                {isSampled && (
                  <button
                    type="button"
                    onClick={handleLoadFullGraph}
                    disabled={isExpanding}
                    className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950 hover:bg-amber-900 text-amber-300 border border-amber-800 cursor-pointer"
                  >
                    {isExpanding ? 'LOADING FULL GRAPH...' : `SAMPLED VIEW — LOAD ALL (${totalEntitiesInCase})`}
                  </button>
                )}
              </div>
              <p className="text-[11px] text-slate-400 font-sans">
                {activeCase?.case_number ? `Case: ${activeCase.case_number} • ` : ''}
                Switch between simplified Overview, interactive Explore graph, and Evidence ledger
              </p>
            </div>
          </div>

          {/* Three Viewing Mode Switcher */}
          <div
            role="tablist"
            aria-label="Knowledge graph viewing modes"
            className="inline-flex items-center bg-slate-950 p-1 rounded-lg border border-slate-800 self-start lg:self-auto shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'overview'}
              onClick={() => setViewMode('overview')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-colors ${
                viewMode === 'overview'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/80 font-bold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5" />
              <span>Overview</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'explore'}
              onClick={() => setViewMode('explore')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-colors ${
                viewMode === 'explore'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/80 font-bold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Compass className="w-3.5 h-3.5" />
              <span>Explore</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'evidence'}
              onClick={() => setViewMode('evidence')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-colors ${
                viewMode === 'evidence'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/80 font-bold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" />
              <span>Evidence</span>
            </button>
          </div>
        </div>

        {/* Domain Switcher: Evidence Connections (entities) vs Supplemental Activity Connections */}
        <div
          role="tablist"
          aria-label="Graph connection domain"
          className="inline-flex flex-wrap items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 self-start"
        >
          <button
            type="button"
            role="tab"
            aria-selected={graphDomain === 'entities'}
            onClick={() => setGraphDomain('entities')}
            className={`px-3 py-1.5 rounded-md text-xs font-mono transition-colors ${
              graphDomain === 'entities'
                ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/80 font-bold'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Evidence Connections ({totalEntitiesInCase} / {totalRelationshipsInCase})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={graphDomain === 'activities'}
            onClick={() => setGraphDomain('activities')}
            className={`px-3 py-1.5 rounded-md text-xs font-mono transition-colors ${
              graphDomain === 'activities'
                ? 'bg-cyan-950 text-cyan-300 border border-cyan-700/80 font-bold'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Activity Connections
          </button>
        </div>

        {/* Summary KPI Strip + Filter Toolbar */}
        {graphDomain === 'entities' && (
        <>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1">
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between">
            <span className="text-[10px] font-mono uppercase text-slate-400">Entities</span>
            <span className="text-sm font-bold font-mono text-slate-100">{summaryStats.entitiesCount}</span>
          </div>
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between">
            <span className="text-[10px] font-mono uppercase text-slate-400">Relationships</span>
            <span className="text-sm font-bold font-mono text-cyan-300">{summaryStats.relationshipsCount}</span>
          </div>
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between">
            <span className="text-[10px] font-mono uppercase text-slate-400">Observed</span>
            <span className="text-sm font-bold font-mono text-emerald-400">{summaryStats.observedCount}</span>
          </div>
          <div className="bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-2 flex items-center justify-between">
            <span className="text-[10px] font-mono uppercase text-slate-400">Inferred</span>
            <span className="text-sm font-bold font-mono text-cyan-400">{summaryStats.inferredCount}</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/80">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search entity, relation, or file..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500 w-56"
              />
            </div>

            <select
              value={classificationFilter}
              onChange={(e) => setClassificationFilter(e.target.value)}
              aria-label="Filter evidence tier"
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Evidence Tiers</option>
              <option value="OBSERVED">Observed (Direct)</option>
              <option value="INFERRED">Inferred (Dual-Source)</option>
            </select>

            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              aria-label="Filter entity category"
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Entity Types</option>
              {Array.from(new Set(activeNodesList.map((n) => getCanonicalEntityType(n)).filter(Boolean)))
                .sort()
                .map((etype) => (
                  <option key={etype} value={etype}>
                    {getEntityMeta(etype).friendlyLabel}
                  </option>
                ))}
            </select>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[11px] font-mono text-slate-400">
              Showing {filteredRawNodes.length} entities • {filteredRawEdges.length} relationships
            </span>
            <button
              type="button"
              onClick={handleResetGraph}
              title="Reset view, category, and filters"
              className="px-2.5 py-1.5 bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800 rounded-lg transition-colors text-xs font-mono flex items-center gap-1"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>RESET</span>
            </button>
          </div>
        </div>
        </>
        )}
      </div>

      {/* Supplemental Activity Connections View */}
      {graphDomain === 'activities' && (
        <ActivityConnectionsPanel activeCase={activeCase} onOpenEvidence={onOpenEvidence} />
      )}

      {/* 2. Main Content Workspace + Right-Side Investigation Explainer Panel */}
      {graphDomain === 'entities' && (
      <div className="flex flex-col lg:flex-row gap-4 items-stretch">
        <div className="flex-1 min-w-0">
          {viewMode === 'overview' && (
            <KnowledgeGraphOverviewMode
              nodes={filteredRawNodes}
              edges={filteredRawEdges}
              nodesById={nodesById}
              selectedCategory={selectedCategory}
              onSelectCategory={setSelectedCategory}
              selectedElement={selectedElement}
              elementType={elementType}
              onSelectElement={handleSelectElement}
              onOpenExploreWithCategory={(cat) => {
                setSelectedCategory(cat || 'ALL');
                setViewMode('explore');
              }}
            />
          )}

          {viewMode === 'explore' && (
            <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden relative shadow-inner h-[580px] lg:h-[660px]">
              {filteredRawNodes.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-3">
                  <Share2 className="w-12 h-12 text-slate-700" />
                  <h3 className="text-sm font-bold text-slate-400 font-sans uppercase">
                    No Matching Entities in Visible Graph
                  </h3>
                  <p className="text-xs text-slate-500 max-w-md font-sans">
                    No entity nodes match the active filters. Clear your search or click Reset to restore all entities.
                  </p>
                </div>
              ) : (
                <>
                  <ReactFlow
                    nodes={nodes}
                    edges={edges}
                    onNodesChange={onNodesChange}
                    onEdgesChange={onEdgesChange}
                    onNodeClick={onNodeClick}
                    onEdgeClick={onEdgeClick}
                    fitView
                    fitViewOptions={{ padding: 0.25, maxZoom: 0.95 }}
                    minZoom={0.2}
                    maxZoom={2.5}
                    defaultEdgeOptions={{ animated: false }}
                  >
                    <Background color="#1e293b" gap={24} size={1} />
                    <Controls className="bg-slate-900 border-slate-800 fill-slate-400" />
                    <MiniMap
                      nodeColor={(node) => getEntityMeta(node.data?.raw).nodeBorder}
                      maskColor="rgba(15, 23, 42, 0.75)"
                      className="bg-slate-950 border border-slate-800 rounded"
                    />
                  </ReactFlow>

                  {/* Restrained Bottom-Left Graph Legend */}
                  <div className="hidden sm:flex items-center gap-3 absolute bottom-3 left-14 bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-1.5 text-[10px] font-mono text-slate-300 pointer-events-none">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-4 h-0.5 bg-emerald-500 inline-block" /> Observed
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-4 h-0 border-t-2 border-dashed border-cyan-400 inline-block" /> Inferred
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-4 h-0.5 bg-amber-400 inline-block" /> Failed Auth
                    </span>
                  </div>
                </>
              )}
            </div>
          )}

          {viewMode === 'evidence' && (
            <KnowledgeGraphEvidenceMode
              edges={filteredRawEdges}
              nodesById={nodesById}
              selectedElement={selectedElement}
              elementType={elementType}
              onSelectElement={handleSelectElement}
            />
          )}
        </div>

        {/* Always-accessible Right-Side Investigation Explainer Panel */}
        <KnowledgeGraphExplainerPanel
          selectedElement={selectedElement}
          elementType={elementType}
          allEdges={activeEdgesList}
          nodesById={nodesById}
          onSelectElement={handleSelectElement}
          onClearSelection={() => {
            setSelectedElement(null);
            setElementType(null);
          }}
          onExpandNode={handleExpandSelectedNode}
          isExpanding={isExpanding}
          expandedNodesCount={expandedNodesCount}
          activeMode={viewMode}
          onOpenInExplore={(node) => {
            handleSelectElement(node, 'node');
            setViewMode('explore');
          }}
          onOpenEvidence={onOpenEvidence}
        />
      </div>
      )}
    </div>
  );
}
