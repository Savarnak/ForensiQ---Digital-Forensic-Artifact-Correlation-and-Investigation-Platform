# ForensiQ â€“ Seven-Agent Architecture Evaluation Report

**Document Version:** 1.0
**Phase:** 7.6 â€“ Final Research Analysis and Project Validation
**Target Architecture:** LangGraph Cyclic Multi-Agent Investigation Engine
**Empirical Benchmark Reference:** CASE-003 Ubuntu ext4 Benchmark Dataset (Phases 7.3 â€“ 7.4)

---

## 1. Overview of the Seven-Agent Collective

ForensiQ implements an autonomous multi-agent collective governed by LangGraph's `StateGraph`. The architecture delegates investigative labor across seven discrete agentic personas, avoiding monolithic prompt bloat and allowing granular control, state auditing, and dynamic replanning.

```mermaid
flowchart TD
    Start([Investigation Initialized]) --> Planner[1. PlannerAgent]
    Planner --> Evidence[2. EvidenceAnalysisAgent]
    Evidence --> Entity[3. EntityExtractionAgent]
    Entity --> Timeline[4. TimelineReconstructionAgent]
    Timeline --> Correlation[5. CorrelationAgent]
    Correlation --> Anomaly[6. AnomalyDetectionAgent]

    Anomaly -- Unresolved Anomalies / New Clues --> Planner
    Anomaly -- Analysis Satisfied --> LeadGen[7. LeadGenerationAgent]
    LeadGen --> HumanReview{Human Reviewer Gate}
    HumanReview -- Adopt / Reject / Modify --> End([Final Investigation Report])
```

---

## 2. Granular Agent Specifications & Experimental Evidence

### 2.1. PlannerAgent
- **Core Responsibility**: Analyzes high-level investigation goals, reads the evidence inventory manifest, decomposes investigation objectives into structured tasks, assigns priorities, and selects execution branches.
- **Inputs**: Case metadata, investigation goals, evidence inventory, prior iteration logs.
- **Outputs**: Ordered task list (`tasks`), execution plan, target evidence subsets.
- **Tools / Subroutines**: Goal decomposition heuristics, task priority ranking.
- **Workflow Position**: Initial execution node (Node 1) and cyclic replanning target.
- **Error Handling**: Gracefully defaults to a generic full-artifact extraction pass if goal phrasing is ambiguous.
- **Human-Review Interaction**: Generates the high-level plan inspectable via the frontend dashboard.
- **Empirical Execution in CASE-003**: Executed successfully across 2 planning cycles (initial plan generation and post-anomaly replanning loop). Successfully decomposed 36 evidence items into file-level analysis tasks.

### 2.2. EvidenceAnalysisAgent
- **Core Responsibility**: Accesses isolated working copies of evidence files, performs initial content triage, extracts structural metadata, identifies relevant text blocks, and logs byte-offset provenance.
- **Inputs**: Task definitions, file paths to working copies, evidence metadata.
- **Outputs**: Raw factual findings (`findings`), extracted text snippets, byte-offset references.
- **Tools / Subroutines**: File readers, line indexers, hash validators.
- **Workflow Position**: Node 2 (immediately follows Planner).
- **Error Handling**: Catches encoding errors (UTF-8 fallback to latin-1/binary bypass) and records warnings without crashing the graph.
- **Human-Review Interaction**: Findings populate the evidentiary audit ledger for human validation.
- **Empirical Execution in CASE-003**: Ingested and mapped 36 of 36 evidence files; generated 4,107 granular provenance references across 21 distinct evidence files.

### 2.3. EntityExtractionAgent
- **Core Responsibility**: Scans findings and raw evidence for domain entities (IP addresses, URLs, domains, filenames, user accounts, software packages).
- **Inputs**: Raw findings, working copy file contents.
- **Outputs**: Extracted entity objects (`entities`) with type, value, and provenance source.
- **Tools / Subroutines**: Regular expression extractors (IPv4/v6, file paths, domains, social handles), semantic entity normalizer.
- **Workflow Position**: Node 3.
- **Error Handling**: Deduplicates redundant entity values; drops malformed strings.
- **Human-Review Interaction**: Extracted entities are rendered in the Knowledge Graph for investigator review.
- **Empirical Execution in CASE-003**: Produced 71 semantic entity candidates (12 True Positives, 59 False Positives, 29 False Negatives). Demonstrates strong IP and file detection (100% precision), but failed on Linux system accounts due to reliance on social `@handle` patterns.

### 2.4. TimelineReconstructionAgent
- **Core Responsibility**: Extracts temporal markers from log files (`auth.log`, `syslog`, shell timestamps), normalizes them to ISO-8601 UTC timestamps, and constructs a sequenced chronological event log.
- **Inputs**: Log findings, temporal strings, evidence metadata.
- **Outputs**: Sequenced event list (`timeline_events`) with normalized timestamps, event categories, and actor bindings.
- **Tools / Subroutines**: Timestamp parsing heuristics (syslog timestamp formats, epoch converters).
- **Workflow Position**: Node 4.
- **Error Handling**: Drops unparseable timestamp rows and logs parsing alerts.
- **Human-Review Interaction**: Outputs master timeline view in the frontend UI.
- **Empirical Execution in CASE-003**: **Omitted during runtime execution** due to a task decomposition rule omission in `PlannerAgent` (see Section 3 below). Generated 0 events in CASE-003 despite engine availability in codebase.

### 2.5. CorrelationAgent
- **Core Responsibility**: Evaluates co-occurrence and semantic relationships between extracted entities across heterogeneous artifacts; generates graph edges for multi-source correlation.
- **Inputs**: Entity lists, findings, evidence provenance logs.
- **Outputs**: Relationship triples (`relationships`) and NetworkX graph structure.
- **Tools / Subroutines**: NetworkX graph generator, co-occurrence matrix, provenance linking.
- **Workflow Position**: Node 5.
- **Error Handling**: Drops self-referential loops and invalid node ID references.
- **Human-Review Interaction**: Direct driver of the interactive Knowledge Graph canvas.
- **Empirical Execution in CASE-003**: Constructed a massive graph of 1,572,864 internal handle pairs and 4,107 provenance links (`MENTIONED_IN`), but achieved 0.00% recall on ground-truth semantic relationships (`MEMBER_OF`, `EXECUTED`, `AUTHENTICATED_FROM`).

### 2.6. AnomalyDetectionAgent
- **Core Responsibility**: Analyzes entity distributions, failed login frequencies, unusual execution times, and irregular system modifications; triggers replanning when high-risk patterns are detected.
- **Inputs**: Discovered entities, relationships, findings, event sequence.
- **Outputs**: Anomaly records (`anomalies`), severity ratings, trigger flags for replanning.
- **Tools / Subroutines**: Statistical outlier detection, threshold scanners (repeated auth failures, root privilege changes).
- **Workflow Position**: Node 6 (evaluation fork).
- **Error Handling**: Caps anomaly generation thresholds to prevent infinite replanning recursion.
- **Human-Review Interaction**: Anomalies flag urgent items on the investigation dashboard.
- **Empirical Execution in CASE-003**: Successfully detected multi-tool execution anomalies and suspicious network indicators, prompting an autonomous loop back to `PlannerAgent` for secondary evidence evaluation.

### 2.7. LeadGenerationAgent
- **Core Responsibility**: Synthesizes correlated findings, anomalies, and entity graphs into cohesive investigative hypotheses and actionable leads.
- **Inputs**: Correlated graph state, anomaly records, case objectives.
- **Outputs**: Structured investigative leads (`leads`) with status `PENDING_REVIEW`, confidence scores, and supporting evidence references.
- **Tools / Subroutines**: LLM lead synthesis prompt, heuristic confidence calculator.
- **Workflow Position**: Node 7 (terminal agent before human gate).
- **Error Handling**: Fails safe to high-confidence factual summaries if lead synthesis confidence is below threshold.
- **Human-Review Interaction**: Directly populates the Human Review queue; leads cannot be finalized without investigator sign-off.
- **Empirical Execution in CASE-003**: Synthesized 1 comprehensive correlation hypothesis (`LEAD-723E475E`) summarizing multi-tool executions. However, factual precision against the 9 verified ground-truth findings was 0/9 due to over-generalization.

---

## 3. In-Depth Root-Cause Analysis: The CASE-003 Planning Omission

One of the most critical discoveries of the Phase 7 empirical benchmarking program was that **successful agent orchestration does not imply successful forensic artifact detection**.

### 3.1. What Happened in CASE-003?
- The orchestration pipeline completed without errors in 34.08 seconds (59.73s total wall clock).
- LangGraph executed all state transitions smoothly across 2 full cycles.
- However, `extracted_events.csv` and `reconstructed_timeline.csv` contained **0 rows (0.00% recall on 83 ground-truth events)**.

### 3.2. Root Cause
1. **Goal Parsing Heuristics**: The initial case goal was phrased as:
   `"Analyze Linux ext4 forensic evidence artifacts to extract entities, correlate connections, reconstruct timelines, and discover anomalies."`
2. **Planner Decomposition Logic**: In `PlannerAgent`, the decomposition rule matched the evidence inventory against task templates. While `EvidenceAnalysisAgent` and `EntityExtractionAgent` were assigned concrete tasks for all 36 files, `TimelineReconstructionAgent` required explicit task items tagged with `task_type="TIMELINE_RECONSTRUCTION"`.
3. **Missing Artifact Association**: The planner lacked a static mapping rule stating:
   `IF file in ['auth.log', 'syslog', '.bash_history'] THEN dispatch TimelineReconstructionAgent`.
4. **Silent Skip**: In LangGraph, when an agent receives an empty task list for its domain in the state dictionary, it records a zero-work completion and passes control to the next node. Because no error was raised, the pipeline proceeded to correlation and lead generation completely devoid of temporal events.

### 3.3. Methodological Lesson
In agentic AI systems, a distinction must be maintained between:
- **Orchestration Integrity**: Did the graph execute all nodes, transition states cleanly, and persist outputs? (ForensiQ: 100% Pass)
- **Domain Competence**: Did the agents dispatch appropriate domain heuristics and extract factual forensic signals? (ForensiQ: 0% Event Recall, 16.9% Entity Precision).

Autonomous LLM planners require deterministic fallback constraints when handling standardized forensic evidence types.
