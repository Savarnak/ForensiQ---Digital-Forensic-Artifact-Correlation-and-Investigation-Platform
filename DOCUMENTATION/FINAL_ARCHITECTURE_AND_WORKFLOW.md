# ForensiQ â€“ Final Architecture and Workflow Specification

**Document Version:** 1.0
**Phase:** 7.6 â€“ Final Research Analysis and Project Validation
**Platform:** ForensiQ â€“ Digital Forensic Artifact Correlation and Investigation Platform
**Target Research Scope:** An Evidence-Centric Agentic AI Framework for Linux Digital Forensics and Cross-Artifact Investigation

---

## 1. Architectural Overview & System Design

ForensiQ is designed as an evidence-centric, agentic investigation platform built to correlate heterogeneous digital forensic artifacts (specifically focused on Linux host systems), extract investigative entities, construct relational graphs, detect behavioral anomalies, and propose human-reviewable investigative leads while enforcing end-to-end cryptographic provenance and audit-chain integrity.

The system is structured across four primary structural layers:
1. **User Experience & Presentation Layer (Frontend)**: React 18 / TypeScript SPA, Tailwind CSS, Lucide icons, interactive canvas visualizations for multi-entity knowledge graphs and timelines.
2. **Application & Orchestration Layer (Backend Core)**: FastAPI (ASGI asynchronous runtime), granular Role-Based Access Control (RBAC), token lifecycle management, rate limiting, and LangGraph-based cyclic agent orchestration.
3. **Forensic Multi-Agent Collective**: Seven specialized autonomous agents executing distinct forensic duties across a shared cyclic blackboard state (`InvestigationState`).
4. **Data Persistence & Cryptographic Integrity Layer**: Dual-dialect relational storage (PostgreSQL / SQLite via SQLAlchemy 2.0 Async), isolated filesystem evidence quarantine (`chmod 0444`), and SHA-256 forward-linked cryptographic audit ledger.

---

## 2. High-Level Architecture Diagram

```mermaid
flowchart TD
    subgraph UI ["User Experience Layer (React 18 / Vite / Tailwind)"]
        Dashboard["Investigation Dashboard"]
        GraphView["Interactive Knowledge Graph (Canvas/D3)"]
        TimelineView["Temporal Sequence & Master Timeline"]
        LeadReview["Human-in-the-Loop Lead Review Interface"]
        AuditView["Cryptographic Audit Trail Inspector"]
    end

    subgraph API ["Gateway & Security Layer (FastAPI Asynchronous Runtime)"]
        AuthMiddleware["JWT Authentication & Token Revocation"]
        RBAC["Granular RBAC (ADMIN, LEAD_INVESTIGATOR, ANALYST, REVIEWER)"]
        RateLimiter["IP / User Sliding-Window Rate Limiter"]
        CaseOwnership["Case-Level & Evidence Access Boundary Checks"]
        PromptSanitizer["Prompt-Injection Containment & Framing"]
    end

    subgraph Storage ["Persistence & Cryptographic Quarantine Layer"]
        DB[(SQLAlchemy Relational Store: SQLite / PostgreSQL)]
        PristineVault["Pristine Evidence Vault (Quarantine chmod 0444)"]
        WorkingVault["Isolated Working-Copy Store"]
        AuditLedger["SHA-256 Cryptographic Chained Audit Ledger"]
    end

    subgraph Agents ["Forensic Multi-Agent Collective (LangGraph Cyclic StateGraph)"]
        Planner["PlannerAgent (Task Decomposition & Replanning)"]
        Analysis["EvidenceAnalysisAgent (Heuristic Parsing & Provenance)"]
        EntityExt["EntityExtractionAgent (Regex & Semantic Extraction)"]
        TimelineExt["TimelineReconstructionAgent (Temporal Normalization)"]
        Correlation["CorrelationAgent (Cross-Artifact Graph Linking)"]
        Anomaly["AnomalyDetectionAgent (Baseline Deviations)"]
        LeadGen["LeadGenerationAgent (Hypothesis & Lead Proposal)"]
    end

    UI <-->|RESTful JSON / SSE Telemetry| API
    API --> Storage
    API -->|Initialize Case Context| Agents
    Agents -->|Read Working Copies Only| WorkingVault
    Agents -->|Append-Only Tamper-Chained Events| AuditLedger
    Agents -->|Persist Findings, Entities, Graphs, Leads| DB
    PristineVault -.->|Read-Only Copy on Ingest| WorkingVault
```

---

## 3. End-to-End Component Analysis & Information Flow

### 3.1. Frontend Presentation Layer
- **Tech Stack**: React 18, Vite, TypeScript, Tailwind CSS, Lucide icons.
- **Component Organization**:
  - `InvestigationDashboard`: High-level operational case summaries, execution status, agent progress trackers, and audit health indicators.
  - `KnowledgeGraphView`: Entity-relationship canvas rendering nodes (IPs, users, files, domains, hashes) and directed edges (`MENTIONED_IN`, identity handles).
  - `TimelineView`: Chronological forensic timeline visualization allowing filtering across artifact types and normalized timestamps.
  - `LeadReview`: Dedicated reviewer workspace displaying agent-generated hypotheses, confidence metrics, supporting evidence citations, and formal adoption/rejection controls.
  - `AuditTrailView`: Interactive ledger verifying SHA-256 block linkages and displaying sequence verification telemetry.

### 3.2. API Gateway and Security Subsystem
- **Runtime**: FastAPI async application (`backend/app/main.py`).
- **Authentication & Authorization**:
  - `JWTService` (`backend/app/core/jwt.py`): Issues HS256 JWT access tokens with short-lived expiration and process-local memory blacklisting (`_revoked_tokens`) for explicit token invalidation.
  - `PasswordSecurity` (`backend/app/core/security.py`): Enforces OWASP-aligned password hashing using Argon2id (`argon2-cffi`).
  - `Role-Based Access Control`: Four hierarchical roles (`ADMIN`, `LEAD_INVESTIGATOR`, `ANALYST`, `REVIEWER`). Ownership checks ensure analysts cannot read or mutate cases assigned to other teams.
- **Defensive Safeguards**:
  - `InMemoryRateLimiter`: Enforces request thresholds per client IP/user ID to prevent denial-of-service on LLM invocation endpoints.
  - `Prompt Boundary Containment`: Encloses all raw evidence strings in explicit delimiter fences (`### RAW EVIDENCE START ### ... ### RAW EVIDENCE END ###`) with explicit meta-instructions instructing downstream reasoning models to ignore embedded directives.

### 3.3. Evidence Ingestion and Integrity Subsystem
- **Dual-Storage Isolation Protocol**:
  1. **Pristine Vault Storage**: Evidence files uploaded via `/api/cases/{case_id}/evidence` are hashed immediately via SHA-256, assigned UUIDs, written to isolated storage, and marked strictly read-only (`chmod 0444` on POSIX / `FILE_ATTRIBUTE_READONLY` on Windows).
  2. **Working-Copy Storage**: Investigation agents never operate directly on pristine vaults. A bit-for-bit duplicate working copy is generated and re-hashed before analysis begins.
  3. **Verification**: In CASE-003, 57 of 57 evidence files maintained 100% cryptographic integrity with 0 hash discrepancies or modifications.

### 3.4. Cryptographically Chained Audit Ledger
- **Data Model**: `AuditEvent` (`backend/app/models/audit.py`).
- **Chaining Mechanism**:
  $$\text{current\_hash}_i = \text{SHA-256}(\text{previous\_hash}_{i-1} \parallel \text{seq}_i \parallel \text{case\_id}_i \parallel \text{event\_type}_i \parallel \text{actor}_i \parallel \text{timestamp}_i \parallel \text{details}_i)$$
  - Genesis block ($i=0$) initializes with $64$ zeros (`'0'*64`).
  - Any post-hoc mutation, reordering, or record deletion completely breaks downstream hash links. In CASE-003, 186 consecutive audit events maintained unbroken chain validity.

### 3.5. Multi-Agent Orchestration Engine (LangGraph)
- **Shared Blackboard State**: An asynchronous dictionary (`InvestigationState`) tracking case goals, evidence manifests, extracted findings, entity lists, relationship triples, timeline events, detected anomalies, and candidate leads.
- **StateGraph Structure**:
  - `PlannerAgent`: Decomposes case goals into sub-tasks and selects active agent pipelines.
  - `EvidenceAnalysisAgent`: Reads working copies, extracts raw textual clues, and logs byte-offset provenance.
  - `EntityExtractionAgent`: Identifies forensic indicators (IP addresses, file paths, URLs, handles).
  - `TimelineReconstructionAgent`: Parses syslog, auth.log, and shell history to create normalized ISO-8601 timeline events.
  - `CorrelationAgent`: Links entities across distinct artifacts and produces NetworkX relational graphs.
  - `AnomalyDetectionAgent`: Compares discovered patterns against baseline heuristics and flags suspicious deviations.
  - `LeadGenerationAgent`: Synthesizes correlated findings into actionable investigative leads for human review.
- **Dynamic Replanning**: Supports autonomous feedback cycles (`AnomalyDetectionAgent` $\rightarrow$ `PlannerAgent` $\rightarrow$ `EvidenceAnalysisAgent`) to investigate anomalies discovered mid-investigation.

---

## 4. Component Verification Status Matrix

| Component | Status | Evidence in Codebase / Tests |
|---|:---:|---|
| **FastAPI Core & REST Endpoints** | Implemented & Verified | `backend/app/main.py`, `backend/app/api/` |
| **Argon2id Password Security** | Implemented & Verified | `backend/app/core/security.py`, unit tests |
| **JWT & Token Revocation** | Implemented (Process-local) | `backend/app/core/jwt.py` (`_revoked_tokens`) |
| **RBAC & Case Access Gates** | Implemented & Verified | `backend/app/api/deps.py`, endpoint decorators |
| **Rate Limiting** | Implemented (Process-local) | `backend/app/core/rate_limiter.py` |
| **Pristine Vault Isolation (`chmod 0444`)** | Implemented & Verified | `backend/app/services/evidence_service.py`, 57/57 CASE-003 files |
| **SHA-256 Audit Hash Chain** | Implemented & Verified | `backend/app/models/audit.py`, 186 CASE-003 chained blocks |
| **LangGraph 7-Agent StateGraph** | Implemented & Verified | `backend/app/agents/investigation_agents.py` |
| **Dynamic Replanning Loop** | Implemented & Verified | Orchestrator conditional edges (`has_unresolved_anomalies`) |
| **Entity Extraction (IP / Files)** | Implemented & Verified | RegEx extraction in `investigation_agents.py` |
| **Entity Extraction (POSIX Accounts/Groups)** | Partially Implemented / Deficient | Relies on `@handle` regex; failed on Linux system accounts |
| **Timeline Reconstruction Engine** | Implemented / Architecture Omission | Engine exists, but was omitted during CASE-003 execution plan |
| **Relational Graph Construction** | Implemented & Verified | NetworkX integration; generated 1.57M handle pairs + 4,107 provenance edges |
| **Forensic Predicate Edge Extraction** | Partially Implemented / Deficient | Lacks structural POSIX relationship rules (`MEMBER_OF`, `EXECUTED`) |
| **Human-in-the-Loop Review Gate** | Implemented & Verified | `LeadStatus.PENDING_REVIEW` schema, requires reviewer adoption |
| **React 18 Production Frontend** | Implemented & Built | `frontend/dist/` (1506 modules compiled cleanly in 12.59s) |
| **Distributed Multi-Worker Sync** | Unverified / Missing | Requires external Redis cache and DB-backed token blacklist |
| **Physical Disk Image Parsing (`.dd`, `.E01`)** | Not Implemented | ForensiQ requires pre-extracted filesystem directory trees |
