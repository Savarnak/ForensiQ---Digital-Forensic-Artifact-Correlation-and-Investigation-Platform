# ForensiQ â€“ Research Contributions and Technical Limitations

**Document Version:** 1.0
**Phase:** 7.6 â€“ Final Research Analysis and Project Validation
**Proposed Paper Scope:** An Evidence-Centric Agentic AI Framework for Linux Digital Forensics and Cross-Artifact Investigation

---

## 1. Classification of Research Contributions

To adhere to rigorous academic standards, potential contributions are formally classified into three categories based on empirical validation:
1. **Demonstrated Contribution**: Functionally implemented and verified through empirical benchmark data.
2. **Partial Contribution**: Architectural foundation and mechanisms implemented, but constrained by parser or planning deficits during benchmarking.
3. **Proposed Future Contribution**: Conceptual or architectural design proposed for future implementation.

```mermaid
pie title Research Contribution Status
    "Demonstrated Contribution" : 2
    "Partial Contribution" : 2
    "Proposed Future Contribution" : 1
```

---

## 2. Granular Evaluation of Candidate Contributions

### Contribution 1: Evidence-Centric Agentic Forensic Orchestration
- **Classification**: **Partial Contribution**
- **Technical Implementation**:
  - Implemented via LangGraph `StateGraph` with 7 specialized agents communicating across an asynchronous blackboard state (`InvestigationState`).
  - Supports cyclic execution where anomaly alerts autonomously trigger replanning cycles (`AnomalyDetectionAgent` $\rightarrow$ `PlannerAgent`).
- **Empirical Evidence**: Executed 2 complete orchestration cycles across 36 forensic files in 34.08 seconds (59.73s total wall clock) with 0 graph execution crashes.
- **Distinction from Conventional Tools**: Traditional tools (Autopsy, EnCase, X-Ways) utilize static linear ingest pipelines. ForensiQ dynamically adjusts its investigation plan based on intermediate anomaly discoveries.
- **Limitations**: In CASE-003, `PlannerAgent` failed to generate task dispatches for `TimelineReconstructionAgent`, demonstrating that orchestration flexibility without deterministic domain guardrails can result in critical omissions.

---

### Contribution 2: Cryptographically Traceable Forensic Workflows
- **Classification**: **Demonstrated Contribution**
- **Technical Implementation**:
  - Dual-vault quarantine architecture (`chmod 0444` pristine storage + working-copy verification).
  - Forward-linked SHA-256 blockchain-style audit ledger (`AuditEvent`).
  - Exact byte-offset and line-level provenance binding for every extracted finding.
- **Empirical Evidence**:
  - 57/57 files verified with 100% hash preservation post-investigation.
  - 186 sequential audit blocks verified with zero broken links.
  - 4,107 granular provenance citations logged across 21 evidence files.
- **Distinction from Conventional Tools**: While commercial DEMS track access logs, ForensiQ mathematically links agent reasoning steps to specific raw byte offsets, ensuring that an AI's claims are directly verifiable against primary evidence.
- **Limitations**: The audit chain is stored internally in the relational database without external cryptographic anchoring (e.g., RFC 3161 timestamping).

---

### Contribution 3: Multi-Agent Cross-Artifact Graph Correlation
- **Classification**: **Partial Contribution**
- **Technical Implementation**:
  - `CorrelationAgent` integrates NetworkX to construct directed multi-attribute entity graphs from heterogeneous forensic sources (`auth.log`, `syslog`, `.bash_history`, `/etc/passwd`).
- **Empirical Evidence**: Successfully generated 1,572,864 internal handle pairs and 4,107 provenance edges (`MENTIONED_IN`).
- **Distinction from Conventional Tools**: Creates unified graphs across operating system logs, authentication databases, and shell sessions rather than isolating each artifact into separate table views.
- **Limitations**: The correlation engine lacked typed POSIX predicate rules (`MEMBER_OF`, `EXECUTED`, `AUTHENTICATED_FROM`), resulting in 0.00% recall on ground-truth semantic relationships.

---

### Contribution 4: Human-Reviewed AI-Generated Investigative Leads
- **Classification**: **Demonstrated Contribution**
- **Technical Implementation**:
  - Dedicated `LeadGenerationAgent` that synthesizes correlated findings and anomaly flags into structured hypothesis leads.
  - Mandatory human review gate: Leads default to `PENDING_REVIEW` and can only be adopted into official findings by a user with the `REVIEWER` role.
  - Prompt-injection containment framing on all raw evidence inputs.
- **Empirical Evidence**: Successfully generated candidate lead `LEAD-723E475E` with confidence scoring and supporting citations.
- **Distinction from Conventional Tools**: Commercial AI assistants (e.g., Cellebrite Genesis) provide free-form conversational chat. ForensiQ implements structured, auditable hypothesis generation subject to formal human sign-off.
- **Limitations**: In CASE-003, the generated lead was an overarching correlation hypothesis rather than a set of granular factual detections, satisfying 0/9 specific ground-truth factual findings.

---

### Contribution 5: Transparent Linux Forensic Investigation Framework
- **Classification**: **Proposed Future Contribution**
- **Technical Implementation**:
  - Open-source, auditable alternative to black-box proprietary mobile/cloud forensic suites.
  - Focuses specifically on Linux ext4 enterprise server environments (SSHD, PAM, bash, systemd).
- **Existing Limitations**:
  - Current regular-expression extractors were calibrated for general indicators (IPs, URLs, handles) and lacked deep Linux system awareness (`/etc/shadow`, cron jobs, PAM modules, systemd journals).
  - True transparency and efficacy in Linux forensics will require formal parser integration with established open-source tools (e.g., Plaso / log2timeline).
