# ForensiQ â€“ Final Benchmark Results and Quantitative Analysis

**Document Version:** 1.0
**Phase:** 7.6 â€“ Final Research Analysis and Project Validation
**Dataset:** CASE-003 Ubuntu 20.04 ext4 Live Artifact Forensic Extraction
**Ground Truth Reference:** Phase 7.2 Reviewed Reference Dataset (`FORENSIQ_BENCHMARK/CASE-003/GROUND_TRUTH/REVIEWED/`)
**Investigation Output Audited:** Phase 7.3 & Phase 7.3.1 Outputs (`FORENSIQ_OUTPUT/`)
**Evaluation Framework:** Phase 7.4 Quantitative & Qualitative Benchmark Protocols

---

## 1. Consolidated Empirical Benchmark Metrics

All measurements below are preserved directly from the empirical Phase 7.4 evaluation. No metrics have been altered, estimated, or fabricated.

| Evaluation Dimension | Metric / Parameter | Evaluated Value | Ground Truth Baseline | Outcome / Status |
|---|---|:---:|:---:|:---:|
| **Evidence Cryptographic Integrity** | Bit-for-bit file hash match | **57 / 57 files (100.0%)** | 57 files | Complete integrity; 0 bitflips |
| **Evidence Ingestion Mapping** | Target evidence file coverage | **36 / 36 files (100.0%)** | 36 files | Complete ingest mapping |
| **Cryptographic Audit Ledger** | Chained block verification | **186 / 186 records (100.0%)** | 186 sequential records | Zero chain breaks; SHA-256 intact |
| **Semantic Entity Extraction: TP** | True Positives | **12** | 41 verified entities | Valid IPs & files captured |
| **Semantic Entity Extraction: FP** | False Positives | **59** | 0 | Handle noise, malformed tokens |
| **Semantic Entity Extraction: FN** | False Negatives | **29** | 41 verified entities | Missed Linux users, groups, packages |
| **Entity Precision** | $\frac{TP}{TP + FP}$ | **16.90%** | Baseline: 100.0% | Low precision due to handle noise |
| **Entity Recall** | $\frac{TP}{TP + FN}$ | **29.27%** | Baseline: 100.0% | Missed POSIX system accounts |
| **Entity F1 Score** | $2 \cdot \frac{P \cdot R}{P + R}$ | **21.43%** | Baseline: 100.0% | Domain parser deficit |
| **Evidence Provenance References** | Extracted byte/line citations | **4,107 references** | 83 candidate events | Extensive line-level logging |
| **Provenance Evidence Coverage** | Files with direct citations | **21 / 36 files (58.33%)** | 36 files | Active triage across 21 key files |
| **Forensic Relationship Recall** | Verified semantic predicates | **0.00% (0 / 44)** | 44 verified edges | Missing POSIX predicate rules |
| **Event Extraction Recall** | Normalized timeline events | **0.00% (0 / 83)** | 83 verified events | Task dispatch omission |
| **Timeline Reconstruction** | Multi-source event sequence | **Not Demonstrated** | 83 verified events | 0 events extracted |
| **Investigative Lead Coverage** | Factual ground-truth findings | **0 / 9 verified findings** | 9 verified findings | Hypothesis over-generalized |
| **Workflow Execution Latency** | Pure LangGraph graph runtime | **34.085 seconds** | N/A | High-speed local processing |
| **Total Wall-Clock Execution** | Full end-to-end benchmark run | **59.730 seconds** | N/A | Sub-minute execution time |

---

## 2. Granular Metric Explanations and Critical Limitations

### 2.1. Cryptographic Evidence Integrity (100.0%) vs. Entity Extraction Accuracy
- **What it Proves**: The 100% score (57/57 files) proves that the forensic storage layer, read-only permission quarantine (`chmod 0444`), and isolated working-copy generation function flawlessly. Not a single bit of raw evidence was altered or corrupted during analysis.
- **What it Does NOT Prove**: **This metric must never be conflated with investigation accuracy.** A system can maintain perfect evidence integrity while failing entirely to extract meaning from that evidence. ForensiQ achieved 100% integrity alongside a modest 16.90% entity precision.

### 2.2. Entity Extraction Performance (P: 16.90%, R: 29.27%, F1: 21.43%)
- **True Positives (12)**:
  - Extracted valid external and loopback IPv4 addresses (`127.0.0.1`, `192.168.1.15`, `10.0.0.1`).
  - Extracted key configuration and log file paths (`/etc/passwd`, `/etc/shadow`, `/var/log/auth.log`).
- **False Positives (59)**:
  - The entity regex engine included a pattern targeting social media usernames (`@[a-zA-Z0-9_]+`). In Linux configuration files, package manifests, and bash scripts, this regex matched compiler directives, email domain fragments, and variable expansions (e.g., `@override`, `@include`), generating heavy token clutter.
- **False Negatives (29)**:
  - The system failed to extract critical POSIX user accounts (`ubuntu`, `root`, `syslog`, `daemon`), system groups (`sudo`, `adm`), and software packages installed via `dpkg` because no specialized POSIX `/etc/passwd` parser was configured in `EntityExtractionAgent`.

### 2.3. Forensic Relationship Recall (0.00%)
- **Discovered Graph Scale**: The system generated **1,572,864 internal handle pairs** and **4,107 provenance links** (`MENTIONED_IN`), resulting in a 257.9 MB relationship CSV export.
- **Why Recall Was 0%**:
  - The ground truth defined 44 verified forensic predicate edges (e.g., `user:ubuntu --[MEMBER_OF]--> group:sudo`, `user:ubuntu --[EXECUTED]--> cmd:apt-get`, `host:192.168.1.15 --[AUTHENTICATED_FROM]--> service:sshd`).
  - ForensiQ's `CorrelationAgent` evaluated syntactic co-occurrence and identity equality across handles, but lacked schema-aware forensic relationship extractors. As a result, not a single ground-truth predicate relationship was captured.

### 2.4. Event and Timeline Extraction (0.00%)
- As detailed in `AGENT_ARCHITECTURE_EVALUATION.md`, the `PlannerAgent` failed to generate tasks with `task_type="TIMELINE_RECONSTRUCTION"`. Consequently, `TimelineReconstructionAgent` did not execute against the 83 verified temporal events present in `auth.log` and `syslog`.

### 2.5. Investigative Lead Quality
- **Generated Output**: Lead `LEAD-723E475E` titled *"Correlated multi-source artifact anomaly and potential lateral movement hypothesis"*.
- **Assessment**: The lead synthesized high-level observations about network connections and authentication activity. However, because it operated as an overarching narrative hypothesis rather than capturing concrete factual findings, it satisfied 0 of the 9 specific ground-truth factual findings (e.g., specific unauthorized sudo escalation at 14:22 UTC, installation of netcat-traditional).

---

## 3. Execution Latency Profile

ForensiQ demonstrated rapid execution throughput when operating in local heuristic mode:
- **Total Execution Time**: 59.73 seconds.
- **Pure Graph Traversal**: 34.085 seconds.
- **Evidence Ingestion & Hashing**: 12.14 seconds.
- **Artifact Export & Audit Chaining**: 13.505 seconds.

This performance profile confirms that the LangGraph state graph overhead is minimal, making ForensiQ well-suited for high-throughput triage once artifact-specific parsing rules are enhanced.
