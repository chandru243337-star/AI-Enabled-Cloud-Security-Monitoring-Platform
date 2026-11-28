# Cloud Security Monitor (`cloudsec-monitor`)

An academic prototype for **AI-Enabled Cloud Security Monitoring, Rule-Based Threat Detection, CSPM, NIST CSF 2.0 Compliance Tracking, and Simulated Incident Response**.

> **Academic Prototype Notice:** All cloud telemetry, CSPM snapshots, and response actions are **SAMPLE / SIMULATED**. No real AWS accounts, firewalls, or OS processes are modified.

---

## Tech Stack
- **Backend:** Java 17 (Spring Boot 3.4.3, Spring Security 6, Spring Data JPA, Hibernate)
- **Database:** MySQL 8.x (production/dev) & H2 in-memory (automated test suite)
- **Frontend:** Vanilla ES6+ JavaScript SPA + Bootstrap 5
- **Build:** Maven Wrapper (`mvnw.cmd`)

---

## Key Modules Implemented
1. **Authentication & RBAC (`auth/`)**: Session-based auth (`JSESSIONID`), CSRF cookie-to-header (`X-XSRF-TOKEN`), account lockout (429), `ADMIN` vs `USER` role guards, audit logging.
2. **Log Ingestion & Normalization (`logs/`)**: CloudTrail JSON/JSONL & VPC Flow CSV parsers, SHA-256 deduplication, 9-filter JPA Specification query API.
3. **CSPM (`cspm/`)**: 8 posture checks (`CSPM-001`..`CSPM-008`) for S3, Security Groups, IAM, CloudTrail, and RDS.
4. **NIST CSF 2.0 Compliance (`compliance/`)**: 22-control educational checklist across `GV`, `ID`, `PR`, `DE`, `RS`, `RC` with transparent scoring and gap analysis.
5. **Rule-Based Threat Detection (`detection/`)**: 3 Anomaly rules (`ANOM-001`..`003`) + 7 Intrusion rules (`INTR-001`..`007`) with sliding-window merging (`WindowUtils`) and 3x magnitude severity escalation.
6. **VPC Network Traffic Analysis (`network/`)**: Flow totals, top talkers, protocol distribution, denied sources, and unusual pattern links.
7. **Correlation & Severity (`correlation/`)**: Union-find grouping (30-min proximity + shared entity keys) and `SeverityModel` (`R1`–`R3`).
8. **Alerts & Incidents (`alerts/`, `incidents/`)**: Strict state-machine transitions (`409` on invalid), multi-alert incident linking, and audit timelines.
9. **Simulated Response (`response/`)**: `RESPONSE_SAFE_TEST_MODE=true` guard, two-step propose/approve/revert lifecycle, mock IP blocklist.
10. **Grounded Security Assistant (`assistant/`)**: Deterministic intent router grounded strictly in local application data.
11. **Dashboard & Reports (`dashboard/`, `reports/`)**: Executive KPI summary and formula-injection-safe RFC-4180 CSV export.

---

## Running Tests
```powershell
cd backend
.\mvnw.cmd test
```
All **153 tests** (unit + integration + E2E) run against H2 in-memory with zero external dependencies.
