# Cloud Security Monitor — Project Guide

Consolidated reference for project planning, module index, recorded decisions, environment baseline, risk register, and completed task tracking. For system & data-flow diagrams, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Execution Overview & Constraints

- **Project:** AI-Enabled Cloud Security Monitoring Platform for Real-Time Threat Detection and Automated Incident Response (`cloudsec-monitor`)
- **Target:** Working academic prototype (NOT a production SOC)
- **Guiding Constraints:**
  - All response actions are **SIMULATION ONLY** (`RESPONSE_SAFE_TEST_MODE=true`) with zero external cloud or host modification.
  - UI and reports clearly label detections as **rule-based** and telemetry/snapshots as **SAMPLE / SIMULATED**.

---

## 2. Module Map

| Module | Package (`com.cloudsec.monitor.`) | Key Classes | Endpoints | Tables |
| :--- | :--- | :--- | :--- | :--- |
| **Common** | `common` | `ApiError`, `PageResponse`, `SafeText`, `HashUtils`, `IpUtils`, `GlobalExceptionHandler` | N/A | None |
| **Config** | `config` | `SecurityConfig`, `WebConfig`, `AppProperties`, `DataSeeder`, `AppUserDetailsService` | N/A | None |
| **Health** | `health` | `HealthController` | `GET /api/health` | None |
| **Auth** | `auth` | `AuthController`, `AuthService`, `UserEntity`, `UserRepository`, `LoginAttemptTracker`, `AuditService` | `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/auth/logout`, `GET /api/auth/me` | `users` |
| **Audit** | `audit` | `AuditLog`, `AuditRepository`, `AuditLogRepository` | `GET /api/reports/audit` | `audit_logs` |
| **Logs** | `logs` | `LogController`, `LogIngestionService`, `CloudTrailParser`, `VpcFlowParser`, `EventMapper`, `LogSpecs`, `CloudLog`, `LogUpload` | `POST /api/logs/upload`, `GET /api/logs`, `GET /api/logs/{id}`, `GET /api/logs/uploads` | `cloud_logs`, `log_uploads` |
| **CSPM** | `cspm` | `CspmController`, `CspmService`, `ConfigResource`, `CspmCheck` (`CSPM-001`..`008`) | `POST /api/cspm/upload`, `POST /api/cspm/scan`, `GET /api/cspm/findings`, `GET /api/cspm/resources` | `config_resources`, `findings` |
| **Compliance** | `compliance` | `ComplianceController`, `ComplianceService`, `NistControl`, `NistControlRepository` | `GET /api/compliance/frameworks/nist-csf-2.0`, `PUT /api/compliance/controls/{id}` | `nist_controls` |
| **Findings** | `findings` | `FindingController`, `FindingService`, `FindingSpecs`, `Finding`, `FindingRepository` | `GET /api/findings`, `GET /api/findings/{id}` | `findings` |
| **Detection** | `detection` | `DetectionController`, `DetectionRunService`, `DetectionRule`, `DetectionRun`, `WindowUtils`, `ANOM-001..003`, `INTR-001..007` | `GET /api/detection/rules`, `PUT /api/detection/rules/{id}`, `POST /api/detection/run`, `GET /api/detection/runs` | `detection_rules`, `detection_runs` |
| **Network** | `network` | `NetworkController`, `NetworkAnalysisService` | `GET /api/network/summary` | Query on `cloud_logs` |
| **Correlation** | `correlation` | `CorrelationService`, `SeverityModel`, `SecurityEvent`, `SecurityEventController`, `SecurityEventRepository` | `GET /api/events`, `GET /api/events/{id}` | `security_events` |
| **Alerts** | `alerts` | `AlertController`, `AlertService`, `Alert`, `AlertRepository` | `GET /api/alerts`, `GET /api/alerts/{id}`, `PUT /api/alerts/{id}/status` | `alerts` |
| **Incidents** | `incidents` | `IncidentController`, `IncidentService`, `Incident`, `IncidentTimelineEntry` | `GET /api/incidents`, `POST /api/incidents`, `PUT /api/incidents/{id}/status`, `POST /api/incidents/{id}/notes` | `incidents`, `incident_timeline` |
| **Response** | `response` | `ResponseActionController`, `ResponseActionService`, `ResponseAction`, `ResponseActionRepository` | `GET /api/response/actions`, `POST /api/response/actions`, `POST /api/response/actions/{id}/approve`, `POST /api/response/actions/{id}/reject`, `POST /api/response/actions/{id}/revert` | `response_actions` |
| **Assistant** | `assistant` | `AssistantController`, `AssistantService` | `POST /api/assistant/ask`, `GET /api/assistant/status` | None |
| **Dashboard & Reports** | `dashboard`, `reports` | `DashboardController`, `ReportController`, `CsvExporter` | `GET /api/dashboard/summary`, `GET /api/reports/findings.csv`, `GET /api/reports/audit` | Aggregates |

---

## 3. Technical Decisions (`DEC-001` – `DEC-006`)

| Decision ID | Date | Topic | Choice | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **DEC-001** | 2026-11-28 | Java Compilation Target | Java 17 Bytecode Release (`<maven.compiler.release>17</maven.compiler.release>`) | Host has JDK 26 installed; targeting 17 ensures runtime portability and strict compatibility with Spring Boot 3.4.x. |
| **DEC-002** | 2026-11-28 | Maven Tooling | Apache Maven Daemon (`mvnd`) + Maven Wrapper (`mvnw.cmd`) | Fast local iteration while keeping portable wrapper builds. |
| **DEC-003** | 2026-11-28 | Package Structure | Feature-based packaging under `com.cloudsec.monitor` | Keeps module boundaries and Graphify navigation clean and token-lean. |
| **DEC-004** | 2026-11-28 | State & Auth Strategy | Stateful Server Session (`JSESSIONID`) + CSRF Cookie-to-Header (`X-XSRF-TOKEN`) | Standard Spring Security 6 session architecture with `HttpOnly` and `SameSite` protections. |
| **DEC-005** | 2026-11-28 | Response Safety | Mandatory Simulation Guard (`RESPONSE_SAFE_TEST_MODE=true`) | Guarantees zero risk of external disruption; all response actions remain mock and reversible. |
| **DEC-006** | 2026-11-28 | NIST CSF 2.0 Control Names | Original one-sentence descriptions and recommended actions | Avoids external text copying while matching official NIST CSF 2.0 (2024) categories. |

---

## 4. Risk Register

| Risk ID | Category | Risk Description | Likelihood | Impact | Mitigation Strategy | Owner |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **RSK-01** | Safety | Accidental real execution of response actions affecting network/cloud. | Low | Critical | Hardcoded safe simulation guard (`RESPONSE_SAFE_TEST_MODE=true`). No `ProcessBuilder`, `Runtime.exec`, or AWS write clients in response module. | Response Service |
| **RSK-02** | Security | Log-injection attacks (stored XSS or CSV formula injection) via untrusted logs. | Medium | High | DOM updates restricted to `textContent` / `el()` helper; CSV export sanitizes formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r` including after newlines). | Common / UI |
| **RSK-03** | Scope / Academic | Misrepresenting rule-based logic as AI/ML or sample data as live AWS monitoring. | Medium | Medium | UI banners and badges explicitly state "Rule-Based Detection" and "SAMPLE / SIMULATED". | All Modules |
| **RSK-04** | Operational | Database unavailability during local automated test execution. | Low | High | Full in-memory H2 support under the `test` profile; MySQL 8.x for dev/prod runs. | Data / Persistence |
| **RSK-05** | Performance | Ingestion overload or unbounded memory growth from large log uploads. | Medium | Medium | Strict file size limit (5 MB), row budget (5,000 records max), bad-row abort threshold (>20%), and streaming parsers. | Log Ingestion |

---

## 5. Environment Baseline (Verified 2026-11-28)

| Component | Details |
| :--- | :--- |
| **OS** | Windows 11 (amd64, 10.0) |
| **JDK** | Oracle JDK 26.0.2 (compiles to Java 17 bytecode via `--release 17`) |
| **Maven** | Apache Maven 3.9.16 (`mvnd`) + `backend/mvnw.cmd` |
| **Git** | Git 2.56.1 |
| **Database** | MySQL 8.x (`MySQL80`, port `3306`) + H2 in-memory (`test` profile) |
| **Python / Graphify** | Python 3.14.7 + Graphify (`graphify` CLI) |
| **Node.js** | Installed (`node --check` for JS syntax verification) |

---

## 6. Phase & Task Completion Summary

```mermaid
flowchart TD
    P0["Phase 0: Discovery & Planning (5%)"] --> P1["Phase 1: Foundation, Security & UI (20%)"]
    P1 --> P2["Phase 2: Log Ingestion, CSPM & Compliance (25%)"]
    P2 --> P3["Phase 3: Threat Detection & Correlation (25%)"]
    P3 --> P4["Phase 4: Alerts, Incidents, Simulation & UI (15%)"]
    P4 --> P5["Phase 5: Integration, Verification & Docs (10%)"]
```

- **Phase 0 (00.1–00.2):** DONE — Environment inspection, planning docs, `.gitignore`, `.graphifyignore`.
- **Phase 1 (01.1–01.5):** DONE — Backend scaffold, persistence round-trips, session/CSRF/lockout auth, responsive SPA shell.
- **Phase 2 (02.1–02.5):** DONE — CloudTrail/VPC Flow upload & normalization, 8 CSPM checks, 22 NIST CSF 2.0 controls, unified Findings API.
- **Phase 3 (03.1–03.5):** DONE — 3 anomaly rules (`ANOM-001`..`003`), 7 intrusion rules (`INTR-001`..`007`), VPC network analysis, union-find correlation & `SeverityModel`.
- **Phase 4 (04.1–04.5):** DONE — Alert lifecycle, Incident timeline & linking, two-step simulated response, grounded assistant, executive dashboard & formula-safe CSV reports.
- **Phase 5 (05.1–05.5):** DONE (05.3 AWS read-only skipped as optional) — E2E integration, security/CSRF/injection checks, 30-bug remediation (`cb119e6`), and documentation (**153 tests passing, 0 failures**).
