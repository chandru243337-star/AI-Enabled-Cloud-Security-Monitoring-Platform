# Project Map

This document is the hand-maintained navigation index tracking modules, key classes, endpoints, database tables, tests, and completion status across tasks.

| Module | Package Path (`com.cloudsec.monitor.`) | Key Classes | Endpoints | Tables | Tests | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Common** | `common` | `ApiError`, `PageResponse`, `SafeText`, `HashUtils`, `IpUtils`, `GlobalExceptionHandler` | N/A | None | Unit tests (16 tests) | Complete (01.1) |
| **Config** | `config` | `SecurityConfig`, `WebConfig`, `AppProperties`, `DataSeeder` | N/A | None | Security tests | Complete (01.1, 01.3) |
| **Health** | `health` | `HealthController` | `GET /api/health` | None | MockMvc health & static tests (2 tests) | Complete (01.1, 01.5) |
| **Auth** | `auth` | `AuthController`, `AuthService`, `UserEntity`, `UserRepository`, `LoginAttemptTracker` | `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/auth/logout`, `GET /api/auth/me` | `users` | MockMvc auth/CSRF/lockout (10 tests) | Complete (01.3) |
| **Persistence** | `persistence` / entities | All JPA entities, repositories, constraints | N/A | `users`, `cloud_logs`, `log_uploads`, `findings`, `alerts`, `incidents`, `response_actions`, etc. | DataJpaTest roundtrips & uniqueness (8 tests) | Complete (01.2) |
| **Audit** | `audit` | `AuditLog`, `AuditRepository`, `AuditService`, `AuditController` | `GET /api/audit` | `audit_logs` | Audit query tests | Planned (01.3) |
| **Logs** | `logs` | `LogController`, `LogIngestionService`, `CloudTrailParser`, `VpcFlowParser`, `EventMapper`, `LogSpecs`, `CloudLog`, `LogUpload` | `POST /api/logs/upload`, `GET /api/logs`, `GET /api/logs/{id}`, `GET /api/logs/uploads` | `cloud_logs`, `log_uploads` | Upload validation, parser/mapper, query filters (22 tests) | Complete (02.1, 02.2) |
| **CSPM** | `cspm` | `CspmController`, `CspmService`, `ConfigResource`, `CspmCheck` | `POST /api/cspm/scan`, `GET /api/cspm/findings`, `GET /api/cspm/resources` | `config_resources`, `findings` | 8 checks unit tests | Planned (02.3) |
| **Compliance** | `compliance` | `ComplianceController`, `ComplianceService`, `NistControl`, `NistControlRepository` | `GET /api/compliance/frameworks/nist-csf-2.0`, `PUT /api/compliance/controls/{id}` | `nist_controls` | Scoring & persistence tests | Planned (02.4) |
| **Findings** | `findings` | `FindingsController`, `Finding`, `FindingRepository` | `GET /api/findings`, `GET /api/findings/{id}` | `findings` | Filter, sort, pagination | Planned (02.5) |
| **Detection** | `detection` | `DetectionController`, `DetectionRunService`, `DetectionRule`, `WindowUtils`, `Rule` | `GET /api/detection/rules`, `PUT /api/detection/rules/{id}`, `POST /api/detection/run` | `detection_rules`, `detection_runs` | Anomaly (ANOM 1-3) & Intrusion (INTR 1-7) tests | Planned (03.2, 03.3) |
| **Network** | `network` | `NetworkController`, `NetworkAnalysisService` | `GET /api/network/summary` | Query on `cloud_logs` | Aggregation & protocol tests | Planned (03.4) |
| **Correlation** | `correlation` | `CorrelationService`, `SeverityModel`, `SecurityEvent`, `SecurityEventRepository` | `GET /api/events`, `GET /api/events/{id}` | `security_events`, `event_findings` | Union-find window, severity rules | Planned (03.5) |
| **Alerts** | `alerts` | `AlertController`, `AlertService`, `Alert`, `AlertRepository` | `GET /api/alerts`, `GET /api/alerts/{id}`, `PUT /api/alerts/{id}/status` | `alerts` | State transitions, min severity | Planned (04.1) |
| **Incidents** | `incidents` | `IncidentController`, `IncidentService`, `Incident`, `IncidentTimelineEntry` | `GET /api/incidents`, `POST /api/incidents`, `PUT /api/incidents/{id}/status`, `POST /api/incidents/{id}/notes` | `incidents`, `incident_timeline` | Multi-alert linking, permission tests | Planned (04.2) |
| **Response** | `response` | `ResponseController`, `ResponseActionService`, `ResponseAction`, `ResponseActionRepository` | `GET /api/response/actions`, `POST /api/response/actions`, `POST /api/response/actions/{id}/approve`, `POST /api/response/actions/{id}/revert` | `response_actions` | Safe-mode guard, simulation reversal | Planned (04.3) |
| **Assistant** | `assistant` | `AssistantController`, `AssistantService`, `IntentRouter`, `ContextBuilder`, `NoopLlmClient` | `POST /api/assistant/ask` | None | Grounded intent & fallback tests | Planned (04.4) |
| **Dashboard** | `dashboard` | `DashboardController`, `DashboardService` | `GET /api/dashboard/summary` | Aggregates | Metric consistency tests | Planned (04.5) |
| **Reports** | `reports` | `ReportController`, `CsvExporter` | `GET /api/reports/{type}/export` | Multiple | Formula-injection safety test | Planned (04.5) |
| **AWS Sync** | `aws` | `AwsController`, `AwsSyncService` | `GET /api/aws/status`, `POST /api/aws/sync` | `cloud_logs`, `findings` | Mocked SDK tests | Optional (05.3) |
