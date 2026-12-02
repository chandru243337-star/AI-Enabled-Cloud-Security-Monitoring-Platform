# Architecture & Decisions

Linked from [[00 - Home]] · Sources: `docs/ARCHITECTURE.md`, `docs/PROJECT_GUIDE.md`, `README.md`

## Tech Stack

- **Backend:** Java 17 bytecode release (`<maven.compiler.release>17</maven.compiler.release>`), Spring Boot 3.4.3, Spring Security 6, Spring Data JPA / Hibernate
- **Databases:** MySQL 8.x (dev/prod) and H2 in-memory (automated tests, 153 tests)
- **Frontend:** Vanilla ES6+ JavaScript SPA (`backend/src/main/resources/static/`), Bootstrap 5, Chart.js 4
- **Build Tooling:** Maven Wrapper (`backend/mvnw.cmd`) / Maven Daemon (`mvnd`)

## End-to-End Pipeline

1. **Ingestion (`logs/`):** CloudTrail JSON/JSONL & VPC Flow CSV → upload validation & SHA-256 deduplication → normalized `cloud_logs`.
2. **Posture & Compliance (`cspm/`, `compliance/`):** 8 CSPM checks (`CSPM-001`..`CSPM-008`) and 22-control NIST CSF 2.0 checklist (`GV`, `ID`, `PR`, `DE`, `RS`, `RC`).
3. **Detection (`detection/`):** 3 Anomaly rules (`ANOM-001`..`003`) + 7 Intrusion rules (`INTR-001`..`007`) using `WindowUtils` and 3x severity escalation → unified `findings`.
4. **Network (`network/`):** Flow totals, top talkers, protocol distribution, denied sources.
5. **Correlation (`correlation/`):** 30-minute union-find clustering on shared entity keys (`SecurityEvent`) + `SeverityModel` (`R1`–`R3`).
6. **Alerts & Incidents (`alerts/`, `incidents/`):** Strict state-machine transitions (`409` on invalid), multi-alert incident linking, and audit timelines.
7. **Simulated Response (`response/`):** Guarded by `RESPONSE_SAFE_TEST_MODE=true`; propose / approve / revert mock IP blocklist actions.
8. **Assistant, Dashboard & Reports (`assistant/`, `dashboard/`, `reports/`):** Grounded deterministic `IntentRouter` (`NoopLlmClient` fallback), executive KPIs, and RFC-4180 formula-safe CSV export.

## Core Abstractions (Graphify God Nodes)

- `Finding` (99 edges) & `FindingRepository` (36 edges)
- `ConfigResource` (48 edges), `ResponseAction` (48 edges), `Severity` (43 edges)
- `Incident` (41 edges), `Alert` (39 edges), `SecurityEvent` (38 edges)
- `NistControl` (36 edges), `DetectionRun` (34 edges)

## Recorded Decisions (`DEC-001` – `DEC-006`) & Guardrails

| ID | Topic | Choice | Rationale |
| :--- | :--- | :--- | :--- |
| **DEC-001** | Java Target | Java 17 bytecode release | Host portability across newer JDKs and Spring Boot 3.4.x |
| **DEC-002** | Build Tool | `mvnw.cmd` / `mvnd` | Portable wrapper + fast local daemon |
| **DEC-003** | Packaging | Feature-based under `com.cloudsec.monitor.*` | Keeps module boundaries and Graphify communities clean |
| **DEC-004** | Auth & CSRF | Stateful `JSESSIONID` + `X-XSRF-TOKEN` cookie-to-header | Spring Security 6 session auth with HttpOnly & SameSite |
| **DEC-005** | Response Guard | `RESPONSE_SAFE_TEST_MODE=true` | Simulation only; no external firewalls, AWS mutations, or OS commands |
| **DEC-006** | NIST CSF 2.0 | Original one-sentence descriptions for all 22 controls | Avoids copying external text; adheres to NIST CSF 2.0 (2024) |

- **Non-Negotiable Safety:** Always preserve `SAMPLE / SIMULATED` provenance labels (`createProvenanceBadge`), enforce `safeTestMode` across `ResponseActionService`, clamp pagination (`page >= 0`, `1 <= size <= 100`), and never commit `.env` or secrets.
