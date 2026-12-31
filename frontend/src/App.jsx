import React, { useState, useEffect } from 'react';
import Header from './components/Header';
import AuthModal from './components/AuthModal';
import { useAuth } from './context/AuthContext';
import WorkstationSidebar from './components/WorkstationSidebar';

// Dedicated Forensic Workstation Components
import InvestigationOverview from './components/InvestigationOverview';
import InvestigationStory from './components/InvestigationStory';
import EvidenceVault from './components/EvidenceVault';
import AudioForensicsView from './components/AudioForensicsView';
import AgentActivity from './components/AgentActivity';
import KnowledgeGraphView from './components/KnowledgeGraphView';
import TimelineView from './components/TimelineView';
import LeadReviewBoard from './components/LeadReviewBoard';
import AuditTrailView from './components/AuditTrailView';
import GapContradictionPanel from './components/GapContradictionPanel';
import ForensicAnomalyPanel from './components/ForensicAnomalyPanel';
import AdminWorkspace from './components/AdminWorkspace';
import ExecutionLogsModal from './components/ExecutionLogsModal';

import {
  fetchHealth,
  getApiBaseUrl,
  fetchCases,
  fetchAllEvidence,
  fetchAnomalies,
  runOrchestrator,
  fetchOrchestratorResults,
  fetchAuditEvents,
  fetchLeads,
  activateBenchmarkCase003,
  activateBenchmarkCase004
} from './services/api';
import {
  AVAILABILITY_STATES,
  checkServerAvailabilityWithRetry,
} from './utils/serverAvailability';

const VALID_WORKSTATION_TABS = [
  'overview',
  'story',
  'evidence',
  'audio',
  'agent',
  'graph',
  'timeline',
  'leads',
  'anomalies',
  'audit',
  'gaps',
  'admin'
];

export default function App() {
  const { currentUser, isAuthenticated, isLoading: authLoading } = useAuth();
  const isAdmin = currentUser?.role === 'ADMIN';

  const [systemStatus, setSystemStatus] = useState(null);
  const [availabilityState, setAvailabilityState] = useState(null);
  const availabilityAbortRef = React.useRef(null);
  const [cases, setCases] = useState([]);
  const [activeCase, setActiveCase] = useState(null);
  const activeCaseIdRef = React.useRef(null);
  activeCaseIdRef.current = activeCase?.id;

  // Monotonically incrementing request-generation identifier to discard out-of-order responses
  const requestGenerationRef = React.useRef(0);

  const [evidenceList, setEvidenceList] = useState([]);
  const [evidenceTotal, setEvidenceTotal] = useState(0);
  const [anomalies, setAnomalies] = useState([]);
  const [isEvidenceLoading, setIsEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState(null);
  const [orchestratorResults, setOrchestratorResults] = useState(null);
  const [auditEvents, setAuditEvents] = useState([]);
  const [leads, setLeads] = useState([]);
  const [isOrchestrating, setIsOrchestrating] = useState(false);
  const [isActivatingCase003, setIsActivatingCase003] = useState(false);
  const [isActivatingCase004, setIsActivatingCase004] = useState(false);
  const [showLogsModal, setShowLogsModal] = useState(false);
  const [focusedEvidenceRef, setFocusedEvidenceRef] = useState(null);
  const [focusedVisualGroup, setFocusedVisualGroup] = useState('ALL');

  // Global Investigator View (default) vs Technical View (expandable)
  const [isTechnicalView, setIsTechnicalView] = useState(false);

  // Tab persistence
  const [activeTab, setActiveTab] = useState(() => {
    const savedTab = localStorage.getItem('activeWorkstationTab');
    return savedTab && VALID_WORKSTATION_TABS.includes(savedTab) ? savedTab : 'overview';
  });

  useEffect(() => {
    localStorage.setItem('activeWorkstationTab', activeTab);
  }, [activeTab]);

  // Persist selected case ID scoped strictly to the authenticated user (never stores credentials or evidence)
  const getCaseStorageKey = (userObj = currentUser) => {
    const uid = userObj?.id || userObj?.username;
    return uid ? `forensiq_selected_case_${uid}` : null;
  };

  const persistSelectedCaseId = (caseId, userObj = currentUser) => {
    const key = getCaseStorageKey(userObj);
    if (!key || !caseId) return;
    try {
      localStorage.setItem(key, String(caseId));
    } catch {
      // Ignore storage quota / privacy mode errors
    }
  };

  const readPersistedCaseId = (userObj = currentUser) => {
    const key = getCaseStorageKey(userObj);
    if (!key) return null;
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  };

  const resolveInitialCase = (casesList, userObj = currentUser) => {
    if (!Array.isArray(casesList) || casesList.length === 0) return null;
    const savedId = readPersistedCaseId(userObj);
    if (savedId) {
      const savedMatch = casesList.find((c) => String(c.id) === String(savedId));
      if (savedMatch) return savedMatch;
      // Clear stale/inaccessible saved case ID
      const key = getCaseStorageKey(userObj);
      if (key) {
        try { localStorage.removeItem(key); } catch { /* ignore */ }
      }
    }
    const benchmarkCase = casesList.find((c) => c.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003');
    return benchmarkCase || casesList[0];
  };

  // Initial load & reset on logout / user change
  useEffect(() => {
    if (!isAuthenticated) {
      requestGenerationRef.current += 1;
      setCases([]);
      setActiveCase(null);
      clearCaseState();
      return;
    }
    if (!currentUser?.id && !currentUser?.username) return;
    loadInitialData(currentUser);
  }, [isAuthenticated, currentUser?.id, currentUser?.username]);

  // Load case-specific data
  useEffect(() => {
    if (!activeCase?.id) return;
    loadCaseData(activeCase.id);
  }, [activeCase?.id]);

  const runAvailabilityCheck = () => {
    if (availabilityAbortRef.current) {
      availabilityAbortRef.current.abort();
    }
    const controller = new AbortController();
    availabilityAbortRef.current = controller;
    setAvailabilityState(AVAILABILITY_STATES.CHECKING);
    checkServerAvailabilityWithRetry({
      baseUrl: getApiBaseUrl(),
      signal: controller.signal,
      onStateChange: (nextState) => {
        if (!controller.signal.aborted) {
          setAvailabilityState(nextState);
          if (nextState === AVAILABILITY_STATES.READY) {
            setSystemStatus({ status: 'ready' });
          } else {
            setSystemStatus({ status: 'degraded' });
          }
        }
      },
    }).finally(() => {
      if (availabilityAbortRef.current === controller) {
        availabilityAbortRef.current = null;
      }
    });
  };

  useEffect(() => () => {
    availabilityAbortRef.current?.abort();
  }, []);

  const loadInitialData = async (userOverride = currentUser) => {
    try {
      const [health, casesList] = await Promise.all([
        fetchHealth().catch(() => ({ status: 'degraded' })),
        fetchCases().catch(() => [])
      ]);
      setSystemStatus(health);
      if (health?.status === 'ready' || health?.status === 'healthy' || health?.status === 'ok') {
        setAvailabilityState(AVAILABILITY_STATES.READY);
      } else {
        runAvailabilityCheck();
      }
      setCases(casesList);

      const initialCase = resolveInitialCase(casesList, userOverride);
      if (initialCase) {
        setActiveCase(initialCase);
        persistSelectedCaseId(initialCase.id, userOverride);
      } else {
        setActiveCase(null);
        clearCaseState();
      }
    } catch (err) {
      console.error('Failed to initialize workstation data:', err);
    }
  };

  const loadCaseData = async (caseId) => {
    if (!caseId) return;
    setIsEvidenceLoading(true);
    setEvidenceError(null);

    // Monotonically increment request generation counter
    requestGenerationRef.current += 1;
    const currentGeneration = requestGenerationRef.current;
    const currentRequestedId = caseId;

    try {
      const [evListResult, orchResults, auditLogs, leadsList, anomResult] = await Promise.all([
        fetchAllEvidence(caseId).catch((err) => {
          console.error(`Failed to fetch evidence for case ${caseId}:`, err);
          if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
            setEvidenceError(err?.message || 'Failed to retrieve evidence artifacts from backend.');
          }
          return { items: [], total: 0 };
        }),
        fetchOrchestratorResults(caseId).catch(() => null),
        fetchAuditEvents(caseId).catch(() => []),
        fetchLeads(caseId).catch(() => []),
        fetchAnomalies(caseId).catch(() => ({ anomalies: [] }))
      ]);

      // Only apply state update if user hasn't switched cases and no newer request was dispatched
      if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
        const items = Array.isArray(evListResult)
          ? evListResult
          : (evListResult && Array.isArray(evListResult.items) ? evListResult.items : []);
        const total = Array.isArray(evListResult) ? evListResult.length : (evListResult?.total ?? items.length);
        setEvidenceList(items);
        setEvidenceTotal(total);
        setOrchestratorResults(orchResults);
        setAuditEvents(auditLogs);
        setLeads(leadsList);
        setAnomalies(Array.isArray(anomResult?.anomalies) ? anomResult.anomalies : []);
      }
    } catch (err) {
      console.error(`Failed to load case data for ${caseId}:`, err);
      if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
        setEvidenceError(err?.message || 'Failed to load case data.');
      }
    } finally {
      if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
        setIsEvidenceLoading(false);
      }
    }
  };

  const clearCaseState = () => {
    setEvidenceList([]);
    setEvidenceTotal(0);
    setOrchestratorResults(null);
    setAuditEvents([]);
    setLeads([]);
    setAnomalies([]);
    setEvidenceError(null);
    setFocusedEvidenceRef(null);
    setFocusedVisualGroup('ALL');
  };

  const handleOpenEvidence = (evidenceRef) => {
    if (!evidenceRef) return;
    setFocusedVisualGroup('ALL');
    setFocusedEvidenceRef(String(evidenceRef));
    setActiveTab('evidence');
  };

  const handleOpenEvidenceGroup = (groupId) => {
    setFocusedEvidenceRef(null);
    setFocusedVisualGroup(groupId || 'ALL');
    setActiveTab('evidence');
  };

  const handleCaseSelect = (caseObj) => {
    if (!caseObj || caseObj.id === activeCase?.id) return;
    clearCaseState();
    setActiveCase(caseObj);
    persistSelectedCaseId(caseObj.id);
  };

  const handleActivateCase003 = async () => {
    setIsActivatingCase003(true);
    try {
      const activated = await activateBenchmarkCase003();
      if (activated && activated.id) {
        clearCaseState();
        const updatedCases = await fetchCases().catch(() => []);
        setCases(updatedCases);
        const target = updatedCases.find((c) => c.id === activated.id || c.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003') || activated;
        setActiveCase(target);
        persistSelectedCaseId(target.id);
      }
    } catch (err) {
      console.error('Failed to activate CASE-003 benchmark:', err);
    } finally {
      setIsActivatingCase003(false);
    }
  };

  const handleActivateCase004 = async () => {
    setIsActivatingCase004(true);
    try {
      const activated = await activateBenchmarkCase004();
      if (activated && activated.id) {
        clearCaseState();
        const updatedCases = await fetchCases().catch(() => []);
        setCases(updatedCases);
        const target = updatedCases.find((c) => c.id === activated.id || c.case_number === 'CASE-2004-NIST-SCHARDT-004') || activated;
        setActiveCase(target);
        persistSelectedCaseId(target.id);
      }
    } catch (err) {
      console.error('Failed to activate CASE-004 benchmark:', err);
    } finally {
      setIsActivatingCase004(false);
    }
  };

  const handleRunOrchestrator = async () => {
    if (!activeCase?.id) return;
    setIsOrchestrating(true);
    try {
      const res = await runOrchestrator(activeCase.id);
      if (res) {
        await loadCaseData(activeCase.id);
      }
    } catch (err) {
      console.error('Orchestration failed:', err);
    } finally {
      setIsOrchestrating(false);
    }
  };

  const handleLeadUpdated = (updatedLead) => {
    setLeads((prev) =>
      prev.map((l) => (l.lead_id === updatedLead.lead_id || l.id === updatedLead.id ? { ...l, ...updatedLead } : l))
    );
  };

  if (authLoading) {
    return (
      <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center space-y-4">
        <div className="w-8 h-8 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        <span className="text-xs font-mono text-slate-400">AUTHENTICATING FORENSIQ WORKSTATION...</span>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <AuthModal onAuthenticated={() => {}} />;
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans select-none antialiased">
      {/* 1. TOP HEADER SHELL */}
      <Header
        systemStatus={systemStatus}
        availabilityState={availabilityState}
        onRetryAvailability={runAvailabilityCheck}
        activeCase={activeCase}
        evidenceCount={evidenceTotal || evidenceList.length}
        isTechnicalView={isTechnicalView}
        onToggleTechnicalView={() => setIsTechnicalView(!isTechnicalView)}
      />

      {/* 2. BODY SPLIT (LEFT SIDEBAR + MAIN WORKSPACE) */}
      <div className="flex-1 flex overflow-hidden min-w-0 w-full">
        {/* Navigation Sidebar */}
        <WorkstationSidebar
          activeTab={activeTab}
          onTabChange={setActiveTab}
          cases={cases}
          activeCase={activeCase}
          onSelectCase={handleCaseSelect}
          onActivateCase003={handleActivateCase003}
          onActivateCase004={handleActivateCase004}
          isActivating={isActivatingCase003}
          isActivating004={isActivatingCase004}
        />

        {/* Primary Content Canvas */}
        <main className="flex-1 min-w-0 p-4 sm:p-5 overflow-y-auto overflow-x-hidden bg-slate-950">
          {activeTab === 'overview' && (
            <InvestigationOverview
              activeCase={activeCase}
              evidenceList={evidenceList}
              evidenceTotal={evidenceTotal}
              orchestratorResults={orchestratorResults}
              auditEvents={auditEvents}
              leads={leads}
              anomalies={anomalies}
              onNavigateTab={setActiveTab}
              onOpenEvidenceGroup={handleOpenEvidenceGroup}
              onOpenEvidence={handleOpenEvidence}
              isTechnicalView={isTechnicalView}
              onToggleTechnicalView={() => setIsTechnicalView(!isTechnicalView)}
            />
          )}

          {activeTab === 'story' && (
            <InvestigationStory
              activeCase={activeCase}
              evidenceList={evidenceList}
              evidenceTotal={evidenceTotal}
              orchestratorResults={orchestratorResults}
              anomalies={anomalies}
              leads={leads}
              onNavigateTab={setActiveTab}
              onOpenEvidence={handleOpenEvidence}
              isTechnicalView={isTechnicalView}
            />
          )}

          {activeTab === 'evidence' && (
            <EvidenceVault
              evidenceList={evidenceList}
              activeCase={activeCase}
              isLoading={isEvidenceLoading}
              error={evidenceError}
              onRetry={() => activeCase?.id && loadCaseData(activeCase.id)}
              isTechnicalView={isTechnicalView}
              onToggleTechnicalView={() => setIsTechnicalView(!isTechnicalView)}
              focusedEvidenceRef={focusedEvidenceRef}
              onClearFocusedEvidence={() => setFocusedEvidenceRef(null)}
              initialVisualGroup={focusedVisualGroup}
              onClearInitialVisualGroup={() => setFocusedVisualGroup('ALL')}
            />
          )}

          {activeTab === 'audio' && (
            <AudioForensicsView
              activeCase={activeCase}
            />
          )}

          {activeTab === 'agent' && (
            <AgentActivity
              orchestratorResults={orchestratorResults}
              isOrchestrating={isOrchestrating}
              onRunOrchestrator={handleRunOrchestrator}
              activeCase={activeCase}
              isTechnicalView={isTechnicalView}
            />
          )}

          {activeTab === 'graph' && (
            <KnowledgeGraphView
              orchestratorResults={orchestratorResults}
              activeCase={activeCase}
              isTechnicalView={isTechnicalView}
              onOpenEvidence={handleOpenEvidence}
            />
          )}

          {activeTab === 'timeline' && (
            <TimelineView
              activeCase={activeCase}
              orchestratorResults={orchestratorResults}
              isTechnicalView={isTechnicalView}
              onOpenEvidence={handleOpenEvidence}
            />
          )}

          {activeTab === 'leads' && (
            <LeadReviewBoard
              activeCase={activeCase}
              leads={leads}
              evidenceList={evidenceList}
              relationships={orchestratorResults?.correlations?.knowledge_graph?.edges || []}
              nodes={orchestratorResults?.correlations?.knowledge_graph?.nodes || []}
              onLeadUpdated={handleLeadUpdated}
              onOpenEvidence={handleOpenEvidence}
              isTechnicalView={isTechnicalView}
            />
          )}

          {activeTab === 'anomalies' && (
            <ForensicAnomalyPanel
              activeCase={activeCase}
              evidenceList={evidenceList}
              onOpenEvidence={handleOpenEvidence}
              isTechnicalView={isTechnicalView}
            />
          )}

          {activeTab === 'audit' && (
            <AuditTrailView
              activeCase={activeCase}
              auditEvents={auditEvents}
              orchestratorResults={orchestratorResults}
              isTechnicalView={isTechnicalView}
            />
          )}

          {activeTab === 'gaps' && (
            <GapContradictionPanel
              activeCase={activeCase}
              orchestratorResults={orchestratorResults}
            />
          )}

          {activeTab === 'admin' && isAdmin && (
            <AdminWorkspace
              cases={cases}
              onCaseUpdated={handleCaseSelect}
            />
          )}
        </main>
      </div>

      {/* Logs Modal */}
      {showLogsModal && orchestratorResults && (
        <ExecutionLogsModal
          logs={orchestratorResults.execution_logs}
          onClose={() => setShowLogsModal(false)}
        />
      )}
    </div>
  );
}
