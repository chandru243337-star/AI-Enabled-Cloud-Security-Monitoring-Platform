# Graph Report - project files  (2026-12-03)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 1407 nodes · 4048 edges · 57 communities (38 shown, 19 thin omitted)
- Extraction: 83% EXTRACTED · 17% INFERRED · 0% AMBIGUOUS · INFERRED: 673 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `cb119e68`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- dom
- RuleContext
- ConfigResource
- SecurityConfig.java
- AssistantService
- Incident
- Alert
- DetectionRule
- app
- NistControl
- org.junit.jupiter.api.Test
- FindingRepository
- Finding
- org.springframework.http.ResponseEntity
- GlobalExceptionHandler.java
- .runDetection
- Severity
- org.springframework.data.jpa.repository.JpaRepository
- ResponseAction
- DetectionRunService.java
- datasource
- PersistenceRoundTripTest.java
- SecurityEvent
- NetworkAnalysisService
- datasource
- UserEntity
- ReportController.java
- AppConfig.java
- org.springframework.transaction.annotation.Transactional
- CspmService
- .getFindings
- org.junit.jupiter.api.Nested
- jpa
- AppProperties
- .isPrivate
- cookie
- AuthController
- AuditRepository
- doc 0
- ResponseActionService
- .csrf
- EventCategory
- .record
- FindingService
- AuditService
- PersistenceRoundTripTest
- CspmIntegrationTest
- MonitorApplication.java
- admin
- llm
- com.cloudsec:cloudsec-monitor
- spring
- console

## God Nodes (most connected - your core abstractions)
1. `Finding` - 101 edges
2. `Severity` - 59 edges
3. `ResponseAction` - 48 edges
4. `Alert` - 46 edges
5. `Incident` - 42 edges
6. `SecurityEvent` - 42 edges
7. `ConfigResource` - 39 edges
8. `FindingRepository` - 37 edges
9. `Provenance` - 37 edges
10. `NistControl` - 36 edges

## Surprising Connections (you probably didn't know these)
- `SecOpsIntegrationTest` --references--> `AlertRepository`  [EXTRACTED]
  backend/src/test/java/com/cloudsec/monitor/SecOpsIntegrationTest.java → backend/src/main/java/com/cloudsec/monitor/alerts/AlertRepository.java
- `SecOpsIntegrationTest` --references--> `AlertService`  [EXTRACTED]
  backend/src/test/java/com/cloudsec/monitor/SecOpsIntegrationTest.java → backend/src/main/java/com/cloudsec/monitor/alerts/AlertService.java
- `SecOpsIntegrationTest` --references--> `IncidentRepository`  [EXTRACTED]
  backend/src/test/java/com/cloudsec/monitor/SecOpsIntegrationTest.java → backend/src/main/java/com/cloudsec/monitor/incidents/IncidentRepository.java
- `SecOpsIntegrationTest` --references--> `IncidentService`  [EXTRACTED]
  backend/src/test/java/com/cloudsec/monitor/SecOpsIntegrationTest.java → backend/src/main/java/com/cloudsec/monitor/incidents/IncidentService.java
- `IncidentService` --references--> `AlertRepository`  [EXTRACTED]
  backend/src/main/java/com/cloudsec/monitor/incidents/IncidentService.java → backend/src/main/java/com/cloudsec/monitor/alerts/AlertRepository.java

## Import Cycles
- None detected.

## Communities (57 total, 19 thin omitted)

### Community 0 - "dom"
Cohesion: 0.08
Nodes (79): apiFetch, apiRequest(), checkAuth(), createBadge(), createProvenanceBadge(), createSeverityBadge(), dom(), el() (+71 more)

### Community 1 - "RuleContext"
Cohesion: 0.08
Nodes (21): AnomalyRules, Anom001VolumeBurstRule, Anom002OffHoursRule, Anom003LargeOutboundRule, DetectionRuleSupport, DetectionRuleEvaluator, FindingDraft, RuleContext (+13 more)

### Community 2 - "ConfigResource"
Cohesion: 0.07
Nodes (13): CspmChecks, Cspm001S3PublicCheck, Cspm002EncryptionDisabledCheck, Cspm003OpenIngressCheck, Cspm004WildcardIamCheck, Cspm005CloudTrailLoggingCheck, Cspm006RdsPublicCheck, Cspm007IamMfaCheck (+5 more)

### Community 4 - "AssistantService"
Cohesion: 0.15
Nodes (6): AssistantService, AskResponse, AssistantController, AskRequest, SourceRef, StatusResponse

### Community 5 - "Incident"
Cohesion: 0.05
Nodes (16): IncidentStatus, CLOSED, CONTAINED, INVESTIGATING, OPEN, RESOLVED, Incident, IncidentService (+8 more)

### Community 6 - "Alert"
Cohesion: 0.08
Nodes (9): Alert, AlertController, StatusUpdateRequest, AlertStatus, ACKNOWLEDGED, FALSE_POSITIVE, IN_PROGRESS, NEW (+1 more)

### Community 7 - "DetectionRule"
Cohesion: 0.09
Nodes (4): DetectionRule, DetectionRuleRepository, TypeReference<>, TypeReference<>

### Community 8 - "app"
Cohesion: 0.12
Nodes (16): min-severity, alerts, aws, detection, name, response, upload, version (+8 more)

### Community 9 - "NistControl"
Cohesion: 0.07
Nodes (8): ComplianceService, ComplianceController, ComplianceSummary, FunctionScore, TypeReference<>, SeedRow, UpdateControlRequest, NistControl

### Community 10 - "org.junit.jupiter.api.Test"
Cohesion: 0.12
Nodes (5): NistControlRepository, ComplianceTest, FindingApiTest, AssistantTests, HealthTests

### Community 11 - "FindingRepository"
Cohesion: 0.25
Nodes (4): AlertRepository, FindingRepository, IncidentRepository, DashboardController

### Community 14 - "GlobalExceptionHandler.java"
Cohesion: 0.17
Nodes (4): GlobalExceptionHandler, ApiError, FieldErrorDetail, SafeTextTests

### Community 16 - "Severity"
Cohesion: 0.15
Nodes (6): Severity, CRITICAL, HIGH, INFO, LOW, MEDIUM

### Community 17 - "org.springframework.data.jpa.repository.JpaRepository"
Cohesion: 0.20
Nodes (3): ConfigResourceRepository, DetectionRunRepository, IncidentTimelineRepository

### Community 20 - "DetectionRunService.java"
Cohesion: 0.14
Nodes (3): CommonUtils, HashUtils, SafeText

### Community 21 - "datasource"
Cohesion: 0.17
Nodes (13): on-profile, activate, import, driver-class-name, password, url, username, doc 1 (+5 more)

### Community 22 - "PersistenceRoundTripTest.java"
Cohesion: 0.08
Nodes (9): Outcome, ALLOWED, DENIED, FAILURE, SUCCESS, UNKNOWN, Provenance, AWS (+1 more)

### Community 23 - "SecurityEvent"
Cohesion: 0.07
Nodes (6): CorrelationService, com.fasterxml.jackson.core.type.TypeReference<List<String>>, SecurityEventController, SeverityModel, Result, SecurityEvent

### Community 24 - "NetworkAnalysisService"
Cohesion: 0.45
Nodes (8): NetworkAnalysisService, DeniedSourceMetric, NetworkSummary, PairMetric, PortMetric, ProtocolMetric, TalkerMetric, TimelinePoint

### Community 25 - "datasource"
Cohesion: 0.11
Nodes (18): app, response, driver-class-name, password, url, username, ddl-auto, dialect (+10 more)

### Community 28 - "ReportController.java"
Cohesion: 0.13
Nodes (4): NetworkController, ReportController, CsvExporter, HealthController

### Community 29 - "AppConfig.java"
Cohesion: 0.14
Nodes (3): UserRepository, AppConfig, DataSeeder

### Community 30 - "org.springframework.transaction.annotation.Transactional"
Cohesion: 0.16
Nodes (5): SecurityEventRepository, ResponseActionRepository, E2EIntegrationTest, PlatformIntegrationTest, SecOpsIntegrationTest

### Community 31 - "CspmService"
Cohesion: 0.27
Nodes (3): CspmService, CspmController, ScanSummary

### Community 33 - "org.junit.jupiter.api.Nested"
Cohesion: 0.09
Nodes (6): CloudLogRepositoryTests, CorrelationTests, DashboardAndReportTests, NetworkAnalysisTests, AlertTests, ResponseActionTests

### Community 34 - "jpa"
Cohesion: 0.20
Nodes (10): ddl-auto, dialect, jdbc, time_zone, hibernate, open-in-view, properties, show-sql (+2 more)

### Community 35 - "AppProperties"
Cohesion: 0.20
Nodes (9): AppProperties, Alerts, Aws, Bootstrap, Admin, Detection, Llm, Response (+1 more)

### Community 36 - ".isPrivate"
Cohesion: 0.14
Nodes (4): IpUtils, CommonUtilsTest, HashUtilsTests, IpUtilsTests

### Community 37 - "cookie"
Cohesion: 0.25
Nodes (8): http-only, same-site, secure, server, port, servlet, session, cookie

### Community 38 - "AuthController"
Cohesion: 0.15
Nodes (7): AuthController, LoginRequest, RegisterRequest, UserResponse, AuthService, LoginAttemptTracker, AttemptRecord

### Community 41 - "doc 0"
Cohesion: 0.29
Nodes (6): doc 0, doc 2, logging, com.cloudsec, org.springframework.security, level

### Community 42 - "ResponseActionService"
Cohesion: 0.19
Nodes (4): ResponseActionService, ApproveRequest, NoteRequest, ProposeRequest

### Community 44 - "EventCategory"
Cohesion: 0.12
Nodes (15): DomainEnums, EventCategory, AUTHENTICATION, AUTHORIZATION, CONFIG_CHANGE, DATA_ACCESS, IAM_CHANGE, NETWORK_FLOW (+7 more)

### Community 47 - "AuditService"
Cohesion: 0.17
Nodes (7): AlertService, AuditService, DetectionRunService, DetectionController, RunRequest, SeedRule, UpdateRuleRequest

### Community 53 - "admin"
Cohesion: 0.40
Nodes (5): email, password, username, bootstrap, admin

### Community 54 - "llm"
Cohesion: 0.40
Nodes (5): llm, api-key, base-url, model, provider

### Community 57 - "spring"
Cohesion: 0.40
Nodes (5): name, spring, active, application, profiles

### Community 58 - "console"
Cohesion: 0.40
Nodes (5): enabled, path, settings, console, web-allow-others

## Knowledge Gaps
- **35 isolated node(s):** `CRITICAL`, `HIGH`, `INFO`, `LOW`, `MEDIUM` (+30 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 343 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **19 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Finding` connect `Finding` to `.getFindings`, `ConfigResource`, `FindingRepository`, `FindingService`, `.runDetection`, `Severity`, `.build`, `.findByDedupeKey`, `DetectionRunService.java`, `PersistenceRoundTripTest.java`, `SecurityEvent`, `NetworkAnalysisService`, `ReportController.java`, `org.springframework.transaction.annotation.Transactional`, `CspmService`?**
  _High betweenness centrality (0.090) - this node is a cross-community bridge._
- **What connects `CRITICAL`, `HIGH`, `INFO` to the rest of the system?**
  _35 weakly-connected nodes found - possible missing edges._
- **Should `dom` be split into smaller, more focused modules?**
  _Cohesion score 0.07628004179728318 - nodes in this community are weakly interconnected._
- **Why does `Severity` connect `Severity` to `RuleContext`, `Incident`, `Alert`, `DetectionRule`, `EventCategory`, `Finding`, `AuditService`, `.build`, `DetectionRunService.java`, `PersistenceRoundTripTest.java`, `SecurityEvent`, `ReportController.java`, `org.springframework.transaction.annotation.Transactional`?**
  _High betweenness centrality (0.062) - this node is a cross-community bridge._
- **Should `RuleContext` be split into smaller, more focused modules?**
  _Cohesion score 0.07507002801120448 - nodes in this community are weakly interconnected._
- **Why does `Incident` connect `Incident` to `FindingRepository`, `org.springframework.http.ResponseEntity`, `Severity`, `PersistenceRoundTripTest.java`, `org.springframework.transaction.annotation.Transactional`?**
  _High betweenness centrality (0.027) - this node is a cross-community bridge._
- **Should `ConfigResource` be split into smaller, more focused modules?**
  _Cohesion score 0.0667578659370725 - nodes in this community are weakly interconnected._