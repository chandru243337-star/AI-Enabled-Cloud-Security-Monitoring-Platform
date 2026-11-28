# Project Work Breakdown & Gantt Order

This plan outlines the sequential task order, cross-task dependencies, and relative effort weights across all project phases. Note: In accordance with [BUILD_SPEC.txt [S9]](file:///d:/project%20files/BUILD_SPEC.txt#L1082), calendar dates are excluded in favor of relative complexity weights.

---

## 1. Phase Progression & Effort Weights

```mermaid
flowchart TD
    P0["Phase 0: Discovery & Planning\n(Weight: 5%)"]
    P1["Phase 1: Foundation, Security & UI\n(Weight: 20%)"]
    P2["Phase 2: Log Ingestion, CSPM & Compliance\n(Weight: 25%)"]
    P3["Phase 3: Threat Detection & Correlation\n(Weight: 25%)"]
    P4["Phase 4: Alerts, Incidents, Simulation & UI\n(Weight: 15%)"]
    P5["Phase 5: Integration, Verification & Final Presentation\n(Weight: 10%)"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5
```

---

## 2. Detailed Task Breakdown & Dependency Graph

| Phase | Task ID | Task Title | Dependencies | Relative Effort |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 0** | **00.1** | Inspect environment | None | 2% |
| | **00.2** | Planning documents and tracker | 00.1 | 3% |
| **Phase 1** | **01.1** | Backend scaffold and health endpoint | 00.2 | 4% |
| | **01.2** | MySQL and persistence | 01.1 | 5% |
| | **01.3** | Authentication and roles | 01.2 | 4% |
| | **01.4** | Frontend shell | 01.3 | 4% |
| | **01.5** | Connect frontend to backend | 01.4 | 3% |
| **Phase 2** | **02.1** | Log model and upload API | 01.5 | 5% |
| | **02.2** | Parsing, normalization, viewer | 02.1 | 6% |
| | **02.3** | CSPM checks (8 rules) | 02.2 | 6% |
| | **02.4** | NIST checklist | 02.2 | 4% |
| | **02.5** | Findings and compliance screens | 02.3, 02.4 | 4% |
| **Phase 3** | **03.1** | Normalized event model finalised | 02.5 | 3% |
| | **03.2** | Anomaly rules (ANOM 1-3) | 03.1 | 6% |
| | **03.3** | Intrusion rules (INTR 1-7) | 03.2 | 6% |
| | **03.4** | Network traffic analysis | 03.3 | 4% |
| | **03.5** | Correlation and severity | 03.4 | 6% |
| **Phase 4** | **04.1** | Alerts & transitions | 03.5 | 3% |
| | **04.2** | Incidents & timeline | 04.1 | 3% |
| | **04.3** | Simulated response | 04.2 | 3% |
| | **04.4** | Security assistant | 04.3 | 3% |
| | **04.5** | Dashboard and reports | 04.4 | 3% |
| **Phase 5** | **05.1** | End-to-end integration | 04.5 | 3% |
| | **05.2** | Security and quality testing | 05.1 | 3% |
| | **05.3** | Optional AWS read-only integration | 05.2 | 1% (Optional) |
| | **05.4** | Defect fixing and demo preparation | 05.2 | 2% |
| | **05.5** | Documentation and final presentation | 05.4 | 1% |
