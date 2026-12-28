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
import AdminWorkspace from './components/AdminWorkspace';
import ExecutionLogsModal from './components/ExecutionLogsModal';

import {
  fetchHealth,
  fetchCases,
  fetchEvidence,
  runOrchestrator,
  fetchOrchestratorResults,
  fetchAuditEvents,
  fetchLeads,
  activateBenchmarkCase003
} from './services/api';

const VALID_WORKSTATION_TABS = [
  'overview',
  'story',
  'evidence',
  'audio',
  'agent',
  'graph',
  'timeline',
  'leads',
  'audit',
  'gaps',
  'admin'
];

export default function App() {
  const { currentUser, isAuthenticated, isLoading: authLoading } = useAuth();
  const isAdmin = currentUser?.role === 'ADMIN';

  const [systemStatus, setSystemStatus] = useState(null);
  const [cases, setCases] = useState([]);
  const [activeCase, setActiveCase] = useState(null);
  const activeCaseIdRef = React.useRef(null);
  activeCaseIdRef.current = activeCase?.id;

  // Monotonically incrementing request-generation identifier to discard out-of-order responses
  const requestGenerationRef = React.useRef(0);

  const [evidenceList, setEvidenceList] = useState([]);
  const [isEvidenceLoading, setIsEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState(null);
  const [orchestratorResults, setOrchestratorResults] = useState(null);
  const [auditEvents, setAuditEvents] = useState([]);
  const [leads, setLeads] = useState([]);
  const [isOrchestrating, setIsOrchestrating] = useState(false);
  const [isActivatingCase003, setIsActivatingCase003] = useState(false);
  const [showLogsModal, setShowLogsModal] = useState(false);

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

  // Initial load
  useEffect(() => {
    if (!isAuthenticated) return;
    loadInitialData();
  }, [isAuthenticated]);

  // Load case-specific data
  useEffect(() => {
    if (!activeCase?.id) return;
    loadCaseData(activeCase.id);
  }, [activeCase?.id]);

  const loadInitialData = async () => {
    try {
      const [health, casesList] = await Promise.all([
        fetchHealth().catch(() => ({ status: 'degraded' })),
        fetchCases().catch(() => [])
      ]);
      setSystemStatus(health);
      setCases(casesList);

      // Default to real-world benchmark CASE-003 if available
      const benchmarkCase = casesList.find((c) => c.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003');
      if (benchmarkCase) {
        setActiveCase(benchmarkCase);
      } else if (casesList.length > 0) {
        setActiveCase(casesList[0]);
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
      const [evListResult, orchResults, auditLogs, leadsList] = await Promise.all([
        fetchEvidence(caseId).catch((err) => {
          console.error(`Failed to fetch evidence for case ${caseId}:`, err);
          if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
            setEvidenceError(err?.message || 'Failed to retrieve evidence artifacts from backend.');
          }
          return [];
        }),
        fetchOrchestratorResults(caseId).catch(() => null),
        fetchAuditEvents(caseId).catch(() => []),
        fetchLeads(caseId).catch(() => [])
      ]);

      // Only apply state update if user hasn't switched cases and no newer request was dispatched
      if (activeCaseIdRef.current === currentRequestedId && requestGenerationRef.current === currentGeneration) {
        // Handle both raw array response and paginated { items: [...], total: ... } response structures
        const items = Array.isArray(evListResult)
          ? evListResult
          : (evListResult && Array.isArray(evListResult.items) ? evListResult.items : []);
        setEvidenceList(items);
        setOrchestratorResults(orchResults);
        setAuditEvents(auditLogs);
        setLeads(leadsList);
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

  const handleCaseSelect = (caseObj) => {
    if (!caseObj || caseObj.id === activeCase?.id) return;
    // Clear evidenceList immediately on case switch to avoid displaying stale artifacts
    setEvidenceList([]);
    setOrchestratorResults(null);
    setAuditEvents([]);
    setLeads([]);
    setActiveCase(caseObj);
  };

  const handleActivateCase003 = async () => {
    setIsActivatingCase003(true);
    try {
      const activated = await activateBenchmarkCase003();
      if (activated && activated.id) {
        // Clear old case artifacts immediately
        setEvidenceList([]);
        setOrchestratorResults(null);
        setAuditEvents([]);
        setLeads([]);

        // Refresh cases list
        const updatedCases = await fetchCases().catch(() => []);
        setCases(updatedCases);

        const target = updatedCases.find((c) => c.id === activated.id || c.case_number === 'CASE-2026-UBUNTU-BENCHMARK-003') || activated;
        setActiveCase(target);
      }
    } catch (err) {
      console.error('Failed to activate CASE-003 benchmark:', err);
    } finally {
      setIsActivatingCase003(false);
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
    return <AuthModal onAuthenticated={loadInitialData} />;
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans select-none antialiased">
      {/* 1. TOP HEADER SHELL */}
      <Header
        systemStatus={systemStatus}
        activeCase={activeCase}
        evidenceCount={evidenceList.length}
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
          isActivating={isActivatingCase003}
        />

        {/* Primary Content Canvas */}
        <main className="flex-1 min-w-0 p-4 sm:p-5 overflow-y-auto overflow-x-hidden bg-slate-950">
          {activeTab === 'overview' && (
            <InvestigationOverview
              activeCase={activeCase}
              evidenceList={evidenceList}
              orchestratorResults={orchestratorResults}
              auditEvents={auditEvents}
              leads={leads}
              onNavigateTab={setActiveTab}
              isTechnicalView={isTechnicalView}
              onToggleTechnicalView={() => setIsTechnicalView(!isTechnicalView)}
            />
          )}

          {activeTab === 'story' && (
            <InvestigationStory
              activeCase={activeCase}
              onNavigateTab={setActiveTab}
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
            />
          )}

          {activeTab === 'graph' && (
            <KnowledgeGraphView
              orchestratorResults={orchestratorResults}
              activeCase={activeCase}
            />
          )}

          {activeTab === 'timeline' && (
            <TimelineView
              activeCase={activeCase}
              orchestratorResults={orchestratorResults}
            />
          )}

          {activeTab === 'leads' && (
            <LeadReviewBoard
              leads={leads}
              onLeadUpdated={handleLeadUpdated}
            />
          )}

          {activeTab === 'audit' && (
            <AuditTrailView
              activeCase={activeCase}
              auditEvents={auditEvents}
              orchestratorResults={orchestratorResults}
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
