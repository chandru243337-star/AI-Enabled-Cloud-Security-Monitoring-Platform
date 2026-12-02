# Agent Operating Guide (`cloudsec-monitor`)

> **Project:** AI-Enabled Cloud Security Monitoring Platform (`d:\project files`)
> **Status:** Academic Prototype — **ALL** cloud telemetry, CSPM snapshots, and response actions are **SAMPLE / SIMULATED**.
> **Knowledge Graph:** `graphify-out/` · **Memory Vault:** `Memory/` · **GitHub Remote:** `https://github.com/chandru243337-star/AI-Enabled-Cloud-Security-Monitoring-Platform.git`

---

## 1. Conversation Startup Protocol (Read First)

At the start of every conversation:

1. **Read this file (`agent.md`)** to align with project rules, architecture, and verification steps.
2. **Load persistent memory** from `Memory/05 - Session Log.md` (and check `Memory/00 - Home.md`, `Memory/01 - Architecture & Decisions.md`, or `Memory/02 - Workflows & Lessons.md` when working on architecture, decisions, or bug fixes).
3. **Orient via Graphify first** (`graphify-out/`):
   - Use `graphify query "<question>"`, `graphify path "<A>" "<B>"`, `graphify explain "<concept>"`, or `graphify section "<heading>"` before grepping or opening many raw source files.
   - Read `graphify-out/GRAPH_REPORT.md` only for broad architectural overview or when targeted queries lack context.
   - Do **not** paste `graphify-out/graph.json` into chat.

---

## 2. Tech Stack & Repository Layout

- **Backend:** Java 17 bytecode release (`<maven.compiler.release>17</maven.compiler.release>`), Spring Boot 3.4.3, Spring Security 6, Spring Data JPA / Hibernate (`backend/`).
- **Database:** MySQL 8.x (local/dev via `.env`, never commit `.env`) & H2 in-memory (automated tests).
- **Frontend:** Vanilla ES6+ JavaScript SPA + Bootstrap 5 + Chart.js 4 (`backend/src/main/resources/static/`).
- **Build & Test:** Maven Wrapper (`backend/mvnw.cmd`) / Maven Daemon (`mvnd`).
- **Feature Packages (`com.cloudsec.monitor.*`):**
  `auth`, `audit`, `logs`, `cspm`, `compliance`, `findings`, `detection`, `network`, `correlation`, `alerts`, `incidents`, `response`, `assistant`, `dashboard`, `reports`, `config`, `common`, `health`, `aws` (optional).
- **Project Docs:** `README.md`, `BUILD_SPEC.txt`, `docs/ARCHITECTURE.md`, `docs/PROJECT_GUIDE.md`.

---

## 3. Non-Negotiable Safety & Honesty Rules

1. **Simulation-Only Response (`DEC-005`):**
   - `RESPONSE_SAFE_TEST_MODE=true` must remain enforced in `ResponseActionService` (`propose`, `approve`, `reject`, `revert`).
   - Never add code that modifies real AWS resources, OS firewalls, processes, or external networks.
2. **Sample / Simulated Provenance:**
   - Preserve `SAMPLE / SIMULATED` provenance labels in backend models, API responses, and frontend UI (`core.js` `createProvenanceBadge`).
3. **No Secrets in Code or Memory:**
   - Never commit `.env`, database passwords, or API keys. Keep secrets out of `Memory/`, logs, and commit messages.
4. **Honest Reporting:**
   - Only report test counts, command outputs, and file behaviors actually observed in the current session.

---

## 4. Coding & Architecture Conventions

- **Auth & CSRF (`DEC-004`):** Stateful session auth (`JSESSIONID`) + cookie-to-header CSRF (`X-XSRF-TOKEN`). In the SPA (`core.js`), keep CSRF promise deduplication intact; in `SecurityConfig`, serialize 401/403 JSON errors via Jackson.
- **Detection & Correlation:**
  - Always sort log events by `eventTime` before sliding-window detection passes.
  - Extend merged windows using timestamp overlap (not array indices), and align `observedValue` with the actual evidence slice.
  - Use `IpUtils` for strict IPv4/IPv6 validation, `CsvExporter.escapeCell` for formula-safe exports, and JSON-encoded `relatedKeys` for correlation.
- **Query Safety:** Clamp `page >= 0` and `1 <= size <= 100` on paginated endpoints; prefer repository `count*` queries over `.findAll()` streams.
- **Frontend SPA:** Guard async route rendering with `renderSeq` in `router.js`.

---

## 5. Build, Test & Verification

Run the full backend test suite after code changes (runs 153 tests against H2 with zero external dependencies):

```powershell
cd backend
.\mvnw.cmd test
```

If frontend JS files change, also verify syntax with `node --check` where available.

---

## 6. Graphify & Memory Maintenance

- **Graphify Auto-Update:** Git hooks (`post-commit`, `post-checkout`, `post-merge`, `post-rewrite`) are installed to rebuild the AST graph automatically on commits. After modifying code mid-session before committing, run:
  ```powershell
  graphify update .
  ```
- **Obsidian Graph Export:** Refresh `Memory/Graph/` when needed via:
  ```powershell
  graphify export obsidian --dir Memory/Graph
  ```
- **Session Memory:** After meaningful feature work, bug fixes, or architectural decisions, append a short entry to `Memory/05 - Session Log.md` (and update `Memory/01 - Architecture & Decisions.md` or `Memory/02 - Workflows & Lessons.md` if applicable).
