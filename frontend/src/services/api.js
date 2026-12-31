const API_BASE = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/+$/, '');

// In-memory access token storage (avoids vulnerable localStorage JWT storage)
let inMemoryAccessToken = null;

export function setAccessToken(token) {
  inMemoryAccessToken = token;
}

export function getAccessToken() {
  return inMemoryAccessToken;
}

async function authFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (inMemoryAccessToken) {
    headers['Authorization'] = `Bearer ${inMemoryAccessToken}`;
  }
  return fetch(url, {
    ...options,
    headers,
    credentials: 'include', // Allows HTTP-only cookie exchange
  });
}

async function parseJsonResponse(res, defaultErrMsg) {
  const text = await res.text();

  if (!res.ok) {
    let detail = text;
    if (text) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && parsed.detail) detail = parsed.detail;
      } catch {
        // Use raw text if not valid JSON
      }
    }
    throw new Error(`API request failed (${res.status}): ${detail || res.statusText || defaultErrMsg}`);
  }

  if (res.status === 204 || !text || !text.trim()) {
    return null;
  }

  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    const trimmed = text.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        return JSON.parse(trimmed);
      } catch {
        // Fall back to error throw below
      }
    }
    throw new Error(`Invalid response format (Content-Type '${contentType}'): ${text.substring(0, 100)}`);
  }

  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`Failed to parse JSON response: ${err.message}`);
  }
}

export async function apiLogin(username, password) {
  const res = await authFetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await parseJsonResponse(res, 'Login failed');
  if (data && data.access_token) {
    setAccessToken(data.access_token);
  }
  return data;
}

export async function apiRegister(username, email, password, role = 'INVESTIGATOR') {
  const res = await authFetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password, role }),
  });
  return parseJsonResponse(res, 'Registration failed');
}

export async function apiGetCurrentUser() {
  const res = await authFetch(`${API_BASE}/auth/me`);
  return parseJsonResponse(res, 'Failed to fetch current user');
}

export async function apiLogout() {
  try {
    await authFetch(`${API_BASE}/auth/logout`, { method: 'POST' });
  } finally {
    setAccessToken(null);
  }
}

export async function fetchAdminUsers() {
  const res = await authFetch(`${API_BASE}/auth/admin/users`);
  return parseJsonResponse(res, 'Failed to fetch user list');
}

export async function createAdminUser(userData) {
  const res = await authFetch(`${API_BASE}/auth/admin/users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(userData),
  });
  return parseJsonResponse(res, 'Failed to create user');
}

export async function updateUserRole(userId, newRole) {
  const res = await authFetch(`${API_BASE}/auth/admin/users/${userId}/role?new_role=${newRole}`, {
    method: 'PUT',
  });
  return parseJsonResponse(res, 'Failed to update user role');
}

export async function assignCaseInvestigator(caseId, assignedInvestigatorId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/assign`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ assigned_investigator_id: assignedInvestigatorId }),
  });
  return parseJsonResponse(res, 'Failed to assign case investigator');
}

export async function fetchHealth() {
  const res = await authFetch(`${API_BASE}/health`);
  return parseJsonResponse(res, 'Backend server unavailable');
}

export async function fetchHealthLive(signal) {
  const res = await authFetch(`${API_BASE}/health/live`, { signal });
  return parseJsonResponse(res, 'Backend process unavailable');
}

export async function fetchHealthReady(signal) {
  const res = await authFetch(`${API_BASE}/health/ready`, { signal });
  return parseJsonResponse(res, 'Backend database not ready');
}

export function getApiBaseUrl() {
  return API_BASE;
}

export async function fetchCases() {
  const res = await authFetch(`${API_BASE}/cases`);
  return parseJsonResponse(res, 'Failed to fetch cases');
}

export async function createCase(caseData) {
  const res = await fetch(`${API_BASE}/cases`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(caseData),
  });
  return parseJsonResponse(res, 'Failed to create case');
}

export async function loadSyntheticCase() {
  const res = await fetch(`${API_BASE}/cases/synthetic`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  return parseJsonResponse(res, 'Failed to load synthetic case 001');
}

export async function loadSyntheticCase002() {
  const res = await fetch(`${API_BASE}/cases/synthetic/case_002`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  return parseJsonResponse(res, 'Failed to load synthetic case 002');
}

export async function activateBenchmarkCase003() {
  const res = await authFetch(`${API_BASE}/cases/activate-benchmark/case-003`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  return parseJsonResponse(res, 'Failed to activate benchmark CASE-003');
}

export async function activateBenchmarkCase004() {
  const res = await authFetch(`${API_BASE}/cases/activate-benchmark/case-004`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  return parseJsonResponse(res, 'Failed to activate benchmark CASE-004');
}

export async function fetchAllEvidence(caseId) {
  const limit = 500;
  let page = 1;
  let totalPages = 1;
  let total = 0;
  const allItems = [];
  while (page <= totalPages && page <= 10) {
    const res = await authFetch(`${API_BASE}/cases/${caseId}/evidence?page=${page}&limit=${limit}`);
    const data = await parseJsonResponse(res, 'Failed to fetch evidence files');
    if (Array.isArray(data)) {
      return { items: data, total: data.length };
    }
    const items = Array.isArray(data?.items) ? data.items : [];
    allItems.push(...items);
    total = data?.total ?? allItems.length;
    totalPages = data?.total_pages ?? 1;
    if (items.length === 0) break;
    page += 1;
  }
  return { items: allItems, total };
}

export async function fetchAnomalies(caseId, { signal } = {}) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/anomalies`, signal ? { signal } : {});
  return parseJsonResponse(res, 'Failed to fetch case anomalies');
}

export async function reviewAnomaly(caseId, anomalyId, action, notes) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/anomalies/${anomalyId}/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, notes }),
  });
  return parseJsonResponse(res, 'Failed to submit anomaly review');
}

export async function fetchCaseEntities(caseId, { page = 1, limit = 50, category, search } = {}) {
  const params = new URLSearchParams({ page: String(page), limit: String(limit) });
  if (category) params.append('category', category);
  if (search) params.append('search', search);

  const res = await authFetch(`${API_BASE}/cases/${caseId}/entities?${params.toString()}`);
  return parseJsonResponse(res, 'Failed to fetch case entities');
}

export async function fetchCaseRelationships(caseId, { page = 1, limit = 50, relationshipType, sourceEntity, targetEntity, search } = {}) {
  const params = new URLSearchParams({ page: String(page), limit: String(limit) });
  if (relationshipType) params.append('relationship_type', relationshipType);
  if (sourceEntity) params.append('source_entity', sourceEntity);
  if (targetEntity) params.append('target_entity', targetEntity);
  if (search) params.append('search', search);

  const res = await authFetch(`${API_BASE}/cases/${caseId}/relationships?${params.toString()}`);
  return parseJsonResponse(res, 'Failed to fetch case relationships');
}

export async function fetchCaseById(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}`);
  return parseJsonResponse(res, 'Failed to fetch case details');
}

export async function uploadEvidence(caseId, fileType, file) {
  const formData = new FormData();
  formData.append('file_type', fileType);
  formData.append('file', file);

  const res = await authFetch(`${API_BASE}/cases/${caseId}/evidence`, {
    method: 'POST',
    body: formData,
  });
  return parseJsonResponse(res, 'Failed to upload evidence');
}

export async function fetchEvidence(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/evidence`);
  return parseJsonResponse(res, 'Failed to fetch evidence files');
}

export async function fetchGoals(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/goals`);
  if (!res.ok) return [];
  try {
    const text = await res.text();
    if (!text || !text.trim()) return [];
    return JSON.parse(text);
  } catch {
    return [];
  }
}

export async function saveGoal(caseId, goalText) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/goals`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ goal_text: goalText, status: 'ACTIVE' }),
  });
  return parseJsonResponse(res, 'Failed to save goal');
}

export async function runOrchestrator(caseId) {
  const res = await authFetch(`${API_BASE}/orchestrator/run/${caseId}`, {
    method: 'POST',
  });
  return parseJsonResponse(res, 'ForensiQ orchestration failed');
}

export async function fetchOrchestratorResults(caseId) {
  const res = await authFetch(`${API_BASE}/orchestrator/results/${caseId}`);
  return parseJsonResponse(res, 'Failed to fetch orchestrator results');
}

export async function fetchTimeline(caseId, { signal } = {}) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/timeline`, signal ? { signal } : {});
  return parseJsonResponse(res, 'Failed to fetch case timeline');
}

export async function fetchGapsAndContradictions(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/analysis/gaps-contradictions`);
  return parseJsonResponse(res, 'Failed to fetch gaps and contradictions');
}

export async function fetchAuditEvents(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/audit`);
  const data = await parseJsonResponse(res, 'Failed to fetch audit events');
  return data || [];
}

export async function verifyCaseAuditChain(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/audit/verify`);
  return parseJsonResponse(res, 'Failed to verify audit hash chain');
}

export async function fetchCaseReport(caseId) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/report`);
  return parseJsonResponse(res, 'Failed to generate investigation report');
}

export async function fetchInvestigationRuns(caseId) {
  const res = await authFetch(`${API_BASE}/orchestrator/runs/${caseId}`);
  return parseJsonResponse(res, 'Failed to fetch investigation runs');
}

export async function fetchInvestigationRunDetails(caseId, runId) {
  const res = await authFetch(`${API_BASE}/orchestrator/runs/${caseId}/${runId}`);
  return parseJsonResponse(res, 'Failed to fetch run details');
}

export function createTelemetryEventSource(caseId) {
  const token = getAccessToken();
  const url = `${API_BASE}/orchestrator/stream/${caseId}`;
  return new EventSource(url, { withCredentials: true });
}

export async function fetchPaginatedEvidence(caseId, params = {}) {
  const searchParams = new URLSearchParams();
  if (params.page) searchParams.set('page', params.page);
  if (params.limit) searchParams.set('limit', params.limit);
  if (params.file_type && params.file_type !== 'ALL') searchParams.set('file_type', params.file_type);
  if (params.search) searchParams.set('search', params.search);

  const qs = searchParams.toString();
  const url = `${API_BASE}/cases/${caseId}/evidence${qs ? `?${qs}` : ''}`;
  const res = await authFetch(url);
  return parseJsonResponse(res, 'Failed to fetch paginated evidence');
}

export async function fetchLeads(caseId, params = {}) {
  const searchParams = new URLSearchParams();
  if (params.status_filter && params.status_filter !== 'ALL') searchParams.set('status_filter', params.status_filter);
  if (params.priority && params.priority !== 'ALL') searchParams.set('priority', params.priority);
  if (params.search) searchParams.set('search', params.search);

  const qs = searchParams.toString();
  const url = `${API_BASE}/cases/${caseId}/leads${qs ? `?${qs}` : ''}`;
  const res = await authFetch(url);
  const data = await parseJsonResponse(res, 'Failed to fetch candidate leads');
  if (!data) return [];
  return Array.isArray(data) ? data : (data.leads || []);
}

export async function approveLead(leadId, investigatorId, reason) {
  const res = await authFetch(`${API_BASE}/leads/${leadId}/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ investigator_id: investigatorId, reason }),
  });
  return parseJsonResponse(res, 'Lead approval failed');
}

export async function rejectLead(leadId, investigatorId, reason) {
  const res = await authFetch(`${API_BASE}/leads/${leadId}/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ investigator_id: investigatorId, reason }),
  });
  return parseJsonResponse(res, 'Lead rejection failed');
}

export async function requestAnalysisLead(leadId, investigatorId, reason) {
  const res = await authFetch(`${API_BASE}/leads/${leadId}/request-analysis`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ investigator_id: investigatorId, reason }),
  });
  return parseJsonResponse(res, 'Request analysis failed');
}

export async function fetchCaseFindings(caseId, { findingType = '', page = 1, limit = 50, signal } = {}) {
  const params = new URLSearchParams();
  if (findingType && findingType !== 'ALL') params.set('finding_type', findingType);
  params.set('page', String(page));
  params.set('limit', String(limit));
  const res = await authFetch(`${API_BASE}/cases/${caseId}/findings?${params.toString()}`, { signal });
  return parseJsonResponse(res, 'Failed to fetch case findings');
}

export async function fetchSupplementalIntelligenceSummary(caseId, { signal } = {}) {
  const res = await authFetch(`${API_BASE}/cases/${caseId}/supplemental-intelligence/summary`, { signal });
  return parseJsonResponse(res, 'Failed to fetch supplemental intelligence summary');
}

// --- Audio Forensics API Helpers ---

export async function fetchAudioModelsStatus() {
  const res = await authFetch(`${API_BASE}/audio/models/status`);
  return parseJsonResponse(res, 'Failed to fetch audio model status');
}

export async function fetchCaseAudioArtifacts(caseId) {
  const res = await authFetch(`${API_BASE}/audio/cases/${caseId}/artifacts`);
  return parseJsonResponse(res, 'Failed to fetch audio artifacts');
}

export async function uploadAudioEvidence(caseId, file) {
  const formData = new FormData();
  formData.append('case_id', caseId);
  formData.append('file', file);
  const res = await authFetch(`${API_BASE}/audio/upload`, {
    method: 'POST',
    body: formData,
  });
  return parseJsonResponse(res, 'Failed to upload audio evidence');
}

export async function analyzeAudioEvidence(payload) {
  const res = await authFetch(`${API_BASE}/audio/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return parseJsonResponse(res, 'Audio analysis failed');
}

export async function transcribeAudioEvidence(evidenceId, languageHint = null) {
  const res = await authFetch(`${API_BASE}/audio/transcribe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ evidence_id: evidenceId, language_hint: languageHint || null }),
  });
  return parseJsonResponse(res, 'Audio transcription failed');
}

export async function diarizeAudioEvidence(evidenceId) {
  const res = await authFetch(`${API_BASE}/audio/diarize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ evidence_id: evidenceId }),
  });
  return parseJsonResponse(res, 'Speaker diarization failed');
}

export async function classifyAudioEvidence(evidenceId, eventThreshold = null) {
  const res = await authFetch(`${API_BASE}/audio/classify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ evidence_id: evidenceId, event_threshold: eventThreshold }),
  });
  return parseJsonResponse(res, 'Audio event classification failed');
}

export async function fetchAudioResults(evidenceId) {
  const res = await authFetch(`${API_BASE}/audio/${evidenceId}/results`);
  return parseJsonResponse(res, 'Failed to fetch audio results');
}

export async function fetchAudioAnalysisHistory(evidenceId, { page = 1, limit = 20 } = {}) {
  const params = new URLSearchParams({ page: String(page), limit: String(limit) });
  const res = await authFetch(`${API_BASE}/audio/${evidenceId}/analyses?${params.toString()}`);
  return parseJsonResponse(res, 'Failed to fetch audio analysis history');
}

export async function fetchAudioAnalysisDetail(analysisId) {
  const res = await authFetch(`${API_BASE}/audio/analyses/${analysisId}`);
  return parseJsonResponse(res, 'Failed to fetch audio analysis details');
}

export async function fetchAudioReport(evidenceId, analysisId = null) {
  const qs = analysisId ? `?analysis_id=${encodeURIComponent(analysisId)}` : '';
  const res = await authFetch(`${API_BASE}/audio/${evidenceId}/report${qs}`);
  return parseJsonResponse(res, 'Failed to export audio report');
}

export async function fetchAudioStreamBlob(evidenceId) {
  const res = await authFetch(`${API_BASE}/audio/${evidenceId}/stream`);
  if (!res.ok) {
    throw new Error(`Failed to stream audio (${res.status})`);
  }
  return res.blob();
}

export async function reviewAudioCorrelation(correlationId, status, reviewerNotes = '') {
  const res = await authFetch(`${API_BASE}/audio/correlations/${correlationId}/review`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status, reviewer_notes: reviewerNotes }),
  });
  return parseJsonResponse(res, 'Failed to submit correlation review');
}

// --- M8C.7F Non-Destructive Multimodal Audio Investigation Helpers ---

export async function fetchMultimodalAudioCapabilities({ signal } = {}) {
  const res = await authFetch(
    `${API_BASE}/orchestrator/multimodal-audio/capabilities`,
    signal ? { signal } : {}
  );
  return parseJsonResponse(res, 'Failed to fetch multimodal audio capabilities');
}

export async function runMultimodalAudioInvestigation(caseId, selectedAudioAnalyses, { signal } = {}) {
  const res = await authFetch(`${API_BASE}/orchestrator/multimodal-audio/${caseId}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ selected_audio_analyses: selectedAudioAnalyses }),
    ...(signal ? { signal } : {}),
  });
  return parseJsonResponse(res, 'Multimodal audio investigation failed');
}
