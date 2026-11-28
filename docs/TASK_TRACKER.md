# Task Tracker

**Resume pointer:** TASK 01.1  
**Last updated:** 2026-11-28  

---

## Task Matrix (25 Tasks)

| Task ID | Phase | Title | Status | Dependencies | Files Touched | Tests | Blockers |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **00.1** | Phase 0 | Inspect environment | **DONE** | None | `docs/ENVIRONMENT_REPORT.md` | Verification commands | None |
| **00.2** | Phase 0 | Planning documents and tracker | **DONE** | 00.1 | `docs/*`, `.gitignore`, `.graphifyignore` | File existence checks | None |
| **01.1** | Phase 1 | Backend scaffold and health endpoint | **PENDING** | 00.2 | `backend/pom.xml`, `backend/src/...` | Context load, /api/health | None |
| **01.2** | Phase 1 | MySQL and persistence | **PENDING** | 01.1 | `backend/src/main/java/...` | @DataJpaTest persistence round-trip | None |
| **01.3** | Phase 1 | Authentication and roles | **PENDING** | 01.2 | `auth/`, `config/SecurityConfig.java` | MockMvc auth/CSRF/lockout | None |
| **01.4** | Phase 1 | Frontend shell | **PENDING** | 01.3 | `backend/.../static/*` | node --check, UI load | None |
| **01.5** | Phase 1 | Connect frontend to backend | **PENDING** | 01.4 | `static/assets/js/api.js`, `auth.js` | E2E login/logout, static serve | None |
| **02.1** | Phase 2 | Log model and upload API | **PENDING** | 01.5 | `logs/LogUpload*`, `logs/LogController` | Validation, size, bad row checks | None |
| **02.2** | Phase 2 | Parsing, normalization, viewer | **PENDING** | 02.1 | `parsers/`, `EventMapper`, `Logs.js` | Unit mapping tests, normal upload | None |
| **02.3** | Phase 2 | CSPM checks | **PENDING** | 02.2 | `cspm/`, `CspmService`, `CspmCheck` | 8 checks unit tests, idempotent scan | None |
| **02.4** | Phase 2 | NIST checklist | **PENDING** | 02.2 | `compliance/`, `NistControl` | Score math, role enforcement | None |
| **02.5** | Phase 2 | Findings and compliance screens | **PENDING** | 02.3, 02.4 | `findings/`, `static/.../findings.js` | API filter/sort, UI load tests | None |
| **03.1** | Phase 3 | Normalized event model finalised | **PENDING** | 02.5 | `logs/CloudLog`, `EventCategory` | Mapper coverage, query tests | None |
| **03.2** | Phase 3 | Anomaly rules | **PENDING** | 03.1 | `detection/rules/ANOM*`, `WindowUtils` | Unit positive/negative/boundary | None |
| **03.3** | Phase 3 | Intrusion rules | **PENDING** | 03.2 | `detection/rules/INTR*`, seed data | Scenarios A-F unit tests | None |
| **03.4** | Phase 3 | Network traffic analysis | **PENDING** | 03.3 | `network/`, `network.js` | Totals/top talkers/flow parsing | None |
| **03.5** | Phase 3 | Correlation and severity | **PENDING** | 03.4 | `correlation/CorrelationService` | Proximity window, severity rules R1-R3 | None |
| **04.1** | Phase 4 | Alerts | **PENDING** | 03.5 | `alerts/AlertService`, `AlertController` | Transition map, min severity | None |
| **04.2** | Phase 4 | Incidents | **PENDING** | 04.1 | `incidents/IncidentService` | Multi-alert linking, status flow | None |
| **04.3** | Phase 4 | Simulated response | **PENDING** | 04.2 | `response/ResponseActionService` | Admin approval, safe mode, revert | None |
| **04.4** | Phase 4 | Security assistant | **PENDING** | 04.3 | `assistant/AssistantService` | Grounded intent answers, fallback | None |
| **04.5** | Phase 4 | Dashboard and reports | **PENDING** | 04.4 | `dashboard/`, `reports/CsvExporter` | Aggregate counts, formula injection test | None |
| **05.1** | Phase 5 | End-to-end integration | **PENDING** | 04.5 | `src/test/java/.../E2EIntegrationTest` | Full pipeline walkthrough test | None |
| **05.2** | Phase 5 | Security and quality testing | **PENDING** | 05.1 | All modules | Auth walk test, XSS/SQLi audit | None |
| **05.3** | Phase 5 | Optional AWS read-only integration | **OPTIONAL** | 05.2 | `aws/AwsSyncService` | Mocked SDK tests | AWS account/credentials optional |
| **05.4** | Phase 5 | Defect fixing and demo preparation | **PENDING** | 05.2 | `database/schema.sql`, `sample-data/` | Clean-setup walkthrough test | None |
| **05.5** | Phase 5 | Documentation and final presentation | **PENDING** | 05.4 | `README.md`, `docs/*` | Final documentation review | None |

---

## Phase Gates Summary
- **Phase 0 Gate:** Completed. Environment verified (JDK 26 targeting 17, Maven mvnd 3.9.16, Git 2.56.1, MySQL 8 reachable, Python 3.14, Graphify 0.9.122). Baseline planning documentation and Git repository initialized.
- **Phase 1 Gate:** Pending completion of Task 01.5.
- **Phase 2 Gate:** Pending completion of Task 02.5.
- **Phase 3 Gate:** Pending completion of Task 03.5.
- **Phase 4 Gate:** Pending completion of Task 04.5.
- **Phase 5 Gate:** Pending completion of Task 05.5.
