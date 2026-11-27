# ForensiQ: An Evidence-Centric Agentic AI Framework for Linux Digital Forensics and Cross-Artifact Investigation

**Research Paper / Project Final Summary**
**Document Version:** 1.0
**Authors:** ForensiQ Research & Engineering Team
**Date:** November 27, 2026
**Artifact Path:** `DOCUMENTATION/FORENSIQ_FINAL_RESEARCH_SUMMARY.md`

---

## 1. Abstract

Digital forensic investigations of modern Linux enterprise hosts are increasingly impeded by the volume and heterogeneity of multi-source artifactsâ€”including system authentication logs, package managers, network sockets, shell histories, and filesystem metadata. While artificial intelligence and Large Language Models (LLMs) offer strong potential for automated log summarization and correlation, prevailing commercial forensic architectures remain either rigid, manual, linear pipelines or conversational chatbots lacking verifiable evidentiary provenance and rigorous execution guardrails.

This paper presents **ForensiQ**, an evidence-centric, multi-agent AI framework designed to autonomously analyze, correlate, and generate investigative leads from heterogeneous Linux forensic artifacts while enforcing cryptographic chain-of-custody and line-level provenance. ForensiQ organizes investigative labor across seven specialized agents orchestrated via a cyclic LangGraph state machine, combining heuristic parsing, relational graph construction (NetworkX), dynamic replanning, and an immutable SHA-256 forward-linked audit ledger. We evaluate ForensiQ against a verified reference dataset comprising 57 live ext4 artifacts from an compromised Ubuntu 20.04 server (CASE-003).

Our empirical results demonstrate **100% cryptographic integrity** (57/57 files preserved with 0 bitflips) and an unbroken **186-record cryptographic audit chain**, completed in **34.085 seconds** of graph execution time. However, our benchmark also exposes critical limitations of unconstrained agentic extraction: entity extraction achieved **16.90% precision** and **29.27% recall** due to social-handle regular expression interference and a lack of dedicated POSIX system parsers; relationship recall was **0.00%** on ground-truth semantic predicates; and a planning heuristic omission prevented the autonomous dispatch of timeline reconstruction. These findings prove that successful agentic orchestration does not guarantee factual forensic detection. We conclude that agentic AI must be paired with deterministic domain-specific parsers, immutable provenance anchors, and formal human-in-the-loop review to achieve evidentiary validity.

---

## 2. Introduction & Background

The ubiquity of Linux in cloud infrastructure, enterprise servers, and containerized microservices has made Linux host systems a primary target for sophisticated adversaries. When investigating advanced persistent threats, unauthorized privilege escalations, or lateral movement, digital forensic investigators must reconstruct complex event sequences across disparate, semi-structured artifact formats:
- PAM and SSH authentication logs (`/var/log/auth.log`)
- System service messages (`/var/log/syslog`)
- Shell execution records (`.bash_history`)
- Account and group definitions (`/etc/passwd`, `/etc/group`)
- Host network mappings (`/etc/hosts`, `/etc/resolv.conf`)
- Package management databases (`/var/lib/dpkg/status`)

Traditional digital forensic tools (e.g., Autopsy, EnCase, X-Ways) excel at raw disk acquisition and file carving, but rely heavily on manual keyword searching and static linear parsing scripts. Conversely, emerging generative AI solutions often function as isolated conversational chatbots that risk hallucinatory factual claims, prompt injection from untrusted logs, and opaque reasoning trails unsuited for legal testimony.

ForensiQ was engineered to bridge this divide by treating **evidence provenance and cryptographic auditability as first-order architectural constraints**.

---

## 3. Problem Statement

Autonomous AI-assisted forensic investigation faces four major technical dilemmas:
1. **The Provenance Gap**: General LLMs produce plausible investigative narratives but rarely bind their assertions to exact byte offsets or lines in the underlying raw evidence.
2. **The Integrity Paradox**: Applying autonomous software agents to forensic storage risks contaminating the primary evidence if write-isolation boundaries are breached.
3. **The Non-Determinism of Agent Planning**: Flexible agentic planners can silently skip vital investigative subroutines (such as timeline parsing) if goal decomposition heuristics lack deterministic constraints.
4. **Adversarial Ingestion Risks**: Attacker-controlled text embedded within log files can trigger indirect prompt-injection attacks, subverting downstream AI reasoning.

---

## 4. Research Objectives

The ForensiQ platform was developed and evaluated against four specific research objectives:
- **RO1**: Architect a multi-agent collective capable of decomposing complex forensic goals into specialized artifact analysis tasks.
- **RO2**: Enforce bit-for-bit evidence preservation and an immutable, cryptographically verifiable audit trail.
- **RO3**: Construct multi-source relational knowledge graphs linking disparate forensic entities across network, host, and user dimensions.
- **RO4**: Subject the autonomous framework to rigorous empirical benchmarking against an independently validated real-world Linux ext4 dataset (CASE-003).

---

## 5. System Architecture

ForensiQ comprises four integrated architectural tiers:

```mermaid
flowchart LR
    subgraph UI ["Presentation Layer"]
        ReactUI["React 18 / Vite / Tailwind SPA"]
        GraphUI["Interactive Graph Canvas"]
        AuditUI["Audit Ledger Explorer"]
    end

    subgraph Core ["Backend Gateway"]
        FastAPI["FastAPI Async Engine"]
        RBAC["RBAC & Case Access Gates"]
        Limiter["Rate Limiting & Token Blacklist"]
    end

    subgraph Collective ["Multi-Agent Collective (LangGraph)"]
        Planner["PlannerAgent"]
        EvidenceAgent["EvidenceAnalysisAgent"]
        EntityAgent["EntityExtractionAgent"]
        TimelineAgent["TimelineReconstructionAgent"]
        CorrelationAgent["CorrelationAgent"]
        AnomalyAgent["AnomalyDetectionAgent"]
        LeadAgent["LeadGenerationAgent"]
    end

    subgraph Storage ["Storage & Integrity Tier"]
        DB[(SQLAlchemy Relational DB)]
        Pristine["Pristine Vault (chmod 0444)"]
        Working["Isolated Working Copies"]
        AuditLedger["SHA-256 Chained Ledger"]
    end

    UI <--> Core
    Core --> Storage
    Core <--> Collective
    Collective --> Working
    Collective --> AuditLedger
    Pristine -.-> Working
```

1. **Frontend Layer**: Single-page application providing operational dashboards, interactive entity-relationship graphs, master timelines, and lead review controls.
2. **Gateway & Security Layer**: FastAPI asynchronous framework enforcing Argon2id password security, short-lived JWTs, process-local rate limiting, and prompt-injection delimiter framing (`### RAW EVIDENCE START/END ###`).
3. **Forensic Multi-Agent Collective**: Seven discrete LangGraph agents operating over an asynchronous shared blackboard state (`InvestigationState`).
4. **Storage & Cryptographic Integrity Tier**: Dual-vault architecture enforcing pristine evidence quarantine (`chmod 0444`), verified working copies, and a forward-linked SHA-256 blockchain-style audit ledger (`AuditEvent`).

---

## 6. The Seven-Agent Workflow

Investigative execution proceeds through the following autonomous pipeline:
1. **PlannerAgent**: Decomposes high-level case goals and manifest files into prioritized task queues.
2. **EvidenceAnalysisAgent**: Reads working copies, extracts raw snippets, and logs line-level and byte-offset provenance.
3. **EntityExtractionAgent**: Scans findings using regular expressions and semantic extractors to identify network, file, and identity indicators.
4. **TimelineReconstructionAgent**: Parses temporal markers into standardized ISO-8601 UTC timestamps.
5. **CorrelationAgent**: Evaluates co-occurrence and produces NetworkX graph structures linking multi-source entities.
6. **AnomalyDetectionAgent**: Detects deviations from baseline behaviors (e.g., failed authentication spikes) and can trigger autonomous replanning cycles back to `PlannerAgent`.
7. **LeadGenerationAgent**: Synthesizes correlated findings into formal hypotheses assigned `LeadStatus.PENDING_REVIEW`, awaiting human investigator sign-off.

---

## 7. Security, Provenance, and Evidence Preservation

ForensiQ implements defense-in-depth principles:
- **Pristine Quarantine**: Ingested files are stored in a dedicated vault with OS-level read-only permissions (`chmod 0444` / read-only attribute).
- **Working-Copy Isolation**: Bit-for-bit duplicates are generated in temporary working directories and verified via SHA-256 before agent execution begins.
- **Cryptographic Audit Ledger**: Every system action, agent transition, finding creation, and hypothesis synthesis is recorded in a forward-chained hash ledger:
  $$\text{current\_hash}_i = \text{SHA-256}(\text{previous\_hash}_{i-1} \parallel \text{seq}_i \parallel \text{case\_id}_i \parallel \text{event\_type}_i \parallel \text{actor}_i \parallel \text{timestamp}_i \parallel \text{details}_i)$$
  Any post-hoc record deletion or tampering immediately invalidates all subsequent verification hashes.
- **Human-in-the-Loop Review**: Generated leads cannot be finalized into formal reports without affirmative review by a user holding the `REVIEWER` role.

---

## 8. CASE-003 Experimental Setup & Methodology

The platform was subjected to an empirical benchmark using **CASE-003**, a real-world forensic dataset extracted from a compromised Ubuntu 20.04 LTS server:
- **Dataset Composition**: 57 raw ext4 forensic files, including `.bash_history`, `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/var/log/auth.log`, `/var/log/syslog`, `/etc/hosts`, and `/var/lib/dpkg/status`.
- **Target Evidence Subset**: 36 primary investigation files.
- **Ground Truth Baseline (Phase 7.2)**: A manually reviewed reference dataset comprising 83 verified events, 41 verified entities, 44 verified relational predicates, and 9 verified factual findings.
- **Independent Execution**: The ground-truth files were kept completely isolated and were never exposed to the agents during investigation execution.

---

## 9. Consolidated Benchmark Results

The table below summarizes the quantitative results established during the Phase 7.4 benchmark evaluation:

| Benchmark Dimension | Measured Metric | Quantitative Result | Reference Baseline |
|---|---|:---:|:---:|
| **Evidence Preservation** | SHA-256 bit-for-bit file verification | **57 / 57 files (100.0%)** | 57 files |
| **Evidence Ingestion** | Target file mapping coverage | **36 / 36 files (100.0%)** | 36 files |
| **Audit Ledger Validity** | Cryptographically chained records | **186 / 186 blocks (100.0%)** | 186 records |
| **Semantic Entity Extraction** | True Positives (TP) | **12** | 41 entities |
| | False Positives (FP) | **59** | 0 |
| | False Negatives (FN) | **29** | 41 entities |
| | **Precision** | **16.90%** | Baseline: 100.0% |
| | **Recall** | **29.27%** | Baseline: 100.0% |
| | **F1 Score** | **21.43%** | Baseline: 100.0% |
| **Evidence Provenance** | Line-level / byte-offset references | **4,107 citations** | 83 candidate events |
| | Cited evidence file coverage | **21 / 36 files (58.33%)** | 36 files |
| **Relational Correlation** | Discovered handle pairs | **1,572,864 pairs** | N/A |
| | Provenance edges (`MENTIONED_IN`) | **4,107 edges** | N/A |
| | **Forensic Predicate Recall** | **0.00% (0 / 44)** | 44 verified edges |
| **Event Extraction** | Normalized timeline events | **0.00% (0 / 83)** | 83 verified events |
| **Investigative Lead Quality**| Verified factual findings covered | **0 / 9 findings** | 9 verified findings |
| **Execution Performance** | LangGraph workflow execution latency | **34.085 seconds** | N/A |
| | Total wall-clock time | **59.730 seconds** | N/A |

---

## 10. Commercial Capability Comparison Summary

In Phase 7.5, ForensiQ was compared against three established enterprise forensic products from Cellebrite across 36 capabilities:
- **Cellebrite Guardian Investigate**: Commercial cloud DEMS providing CJIS-compliant multi-agency sharing and evidentiary chain of custody. ForensiQ matches its integrity standards via SHA-256 quarantine and chained audit logging, but lacks enterprise multi-agency web portals.
- **Cellebrite Genesis**: Agentic conversational AI designed for evidence triage and narrative drafting. ForensiQ provides a more modular, multi-agent LangGraph architecture with dynamic replanning loops and prompt-injection containment, whereas Genesis focuses on mobile and chat extractions.
- **Cellebrite Pathfinder**: Enterprise cross-case link analytics and unified multi-source timeline engine. Pathfinder includes over 100 proprietary decoders for mobile, cloud, and CDR formats. ForensiQ currently lacks proprietary decoders and physical disk image parsing (`.dd`, `.E01`), operating strictly on pre-extracted filesystem trees.

---

## 11. Demonstrated Research Contributions

1. **Evidence-Centric Agentic Orchestration**: Demonstrated an asynchronous multi-agent architecture in LangGraph capable of autonomous replanning triggered by intermediate anomaly detections.
2. **Mathematical Chain-of-Custody**: Demonstrated that an autonomous AI investigation platform can enforce 100% cryptographic file integrity alongside an unbroken 186-block SHA-256 forward-linked audit ledger.
3. **Line-Level Evidentiary Provenance**: Demonstrated automated binding of agent findings to 4,107 granular byte-offset citations across 21 primary evidence files.
4. **Human-in-the-Loop AI Governance**: Implemented an auditable lead generation model that separates hypothesis generation from legal adoption via mandatory reviewer sign-off.

---

## 12. Technical Limitations & Lessons Learned

The CASE-003 empirical benchmark yielded vital lessons regarding the design of autonomous forensic AI:
1. **The Separation of Orchestration and Detection**: High-speed, error-free orchestration (34.08s graph execution) does not equal forensic detection accuracy.
2. **Regex Interference in Operating System Forensics**: Using social-media handle regexes (`@[a-zA-Z0-9_]+`) in Linux server environments produced 59 false positives from compiler annotations and scripts while missing 100% of standard POSIX usernames.
3. **The Necessity of Deterministic Planning Guardrails**: Flexible LLM planning allowed `PlannerAgent` to omit timeline extraction tasks entirely. Future forensic AI planners must enforce mandatory deterministic task templates tied to detected file types.
4. **Relational Predicate Scarcity**: Building large co-occurrence graphs (1.57M pairs) is ineffective without typed forensic schemas (`MEMBER_OF`, `EXECUTED`, `AUTHENTICATED_FROM`).

---

## 13. Future Work

To advance ForensiQ from a research prototype to an operational forensic tool, future research will focus on:
- **Integration of Standard Open-Source Parsers**: Embedding Plaso / log2timeline and python-evtx as deterministic extraction tools within `EvidenceAnalysisAgent`.
- **Typed Forensic Knowledge Graphs**: Defining strict ontology schemas for POSIX system relationships.
- **External Audit Anchoring**: Anchoring internal SHA-256 audit blocks to RFC 3161 trusted timestamping authorities or public append-only transparency logs.
- **Distributed State Synchronization**: Replacing process-local rate limiters and token blacklists with centralized Redis and database-backed stores.

---

## 14. Conclusion

ForensiQ demonstrates that autonomous multi-agent AI can be successfully integrated with rigorous cryptographic integrity controls to accelerate Linux digital forensic triage. By subjecting the platform to an independent real-world benchmark (CASE-003), this research provides a transparent, empirical baseline that highlights both the immense promise of agentic correlation and the critical necessity of domain-specific parsing and deterministic planning guardrails.
