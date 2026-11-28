# Architecture and Data Flow

## 1. System Component Architecture

```mermaid
flowchart TD
    subgraph Client["Presentation Tier (Browser)"]
        SPA["Vanilla JS Single Page App\n(HTML5, CSS3, ES Modules, Bootstrap 5.3, Chart.js 4)"]
    end

    subgraph Security["Security & Routing Tier"]
        GW["Spring Security 6 Filter Chain\n(Session Auth, CSRF Token, Method Security, Rate Limiter)"]
    end

    subgraph CoreBackend["Application & Domain Services"]
        AUTH["Auth & Audit\n(BCrypt, Lockout Tracker, Audit Logs)"]
        LOGS["Log Processing Engine\n(CloudTrail JSON, VPC Flow CSV, Normalizer)"]
        CSPM["CSPM Engine\n(8 Rule Evaluators, Config Scanners)"]
        COMP["Compliance Engine\n(NIST CSF 2.0 Evaluator & Scoring)"]
        DET["Threat Detection Engine\n(3 Anomaly Rules, 7 Intrusion Rules, Sliding Window)"]
        NET["Network Traffic Analysis\n(Top Talkers, Ports, Protocol Stats)"]
        CORR["Correlation & Severity Engine\n(30m Union-Find Proximity, Severity R1-R3)"]
        ALERTS["Alert Management\n(Lifecycle Transitions, Min Severity Filter)"]
        INC["Incident Management\n(Timeline, Multi-Alert Linking, Permissions)"]
        RESP["Simulated Response Engine\n(Safe Test Guard, Reversible Actions, Simulation Badges)"]
        ASST["Security Assistant\n(Grounded Context Builder, Rule-based Intent Router, Fallback)"]
        DASH["Dashboard & Reporting\n(Aggregates, CSV Exporter with Formula Escaping)"]
    end

    subgraph DataTier["Data Persistence Tier"]
        JPA["Spring Data JPA / Hibernate ORM\n(UTC Timestamps, Parameterized JPQL)"]
        DB[("MySQL 8.x Database\n(H2 in-memory for testing)")]
    end

    SPA -->|HTTPS / JSON + CSRF| GW
    GW --> AUTH
    GW --> LOGS
    GW --> CSPM
    GW --> COMP
    GW --> DET
    GW --> NET
    GW --> CORR
    GW --> ALERTS
    GW --> INC
    GW --> RESP
    GW --> ASST
    GW --> DASH

    AUTH & LOGS & CSPM & COMP & DET & NET & CORR & ALERTS & INC & RESP & ASST & DASH --> JPA
    JPA --> DB
```

---

## 2. End-to-End Data Flow Pipeline

```mermaid
flowchart LR
    A["Raw Log Files\n(CloudTrail JSON, VPC Flow CSV)"] --> B["Upload Validation Pipeline\n(Size, Format, Dedupe Hash)"]
    B --> C["Event Normalizer & Mapper\n(Single Normalized CloudLog Schema)"]
    C --> D[("Persistence\n(cloud_logs)")]
    
    D --> E["Detection Engine\n(ANOM-001..003 & INTR-001..007)"]
    CFG["Cloud Config JSON"] --> F["CSPM Evaluator\n(8 Security Checks)"]
    
    E --> G["Normalized Findings\n(findings table)"]
    F --> G
    
    G --> H["Correlation Engine\n(30-Minute Union-Find Clustering)"]
    H --> I["Security Events\n(Multi-Finding Aggregates)"]
    I --> J["Severity Scoring Engine\n(Rules R1 - R3 Escalation)"]
    
    J --> K["Alert Generation\n(Min Severity Filter)"]
    K --> L["Incident Creation & Timeline\n(Investigation Workflow)"]
    L --> M["Admin-Approved Simulated Response\n(Two-Person Rule, Reversible)"]
    M --> N["Audit Trail & Analytics Dashboard\n(Exportable Reports, Visual Graphs)"]
```
