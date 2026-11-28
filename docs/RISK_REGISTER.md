# Risk Register

| Risk ID | Category | Risk Description | Likelihood | Impact | Mitigation Strategy | Owner |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **RSK-01** | Safety | Accidental real execution of response actions affecting network/cloud. | Low | Critical | Hardcoded safe simulation guard (`RESPONSE_SAFE_TEST_MODE=true`). No network execution classes (`ProcessBuilder`, `Runtime.exec`, AWS write clients) in response module. | Response Service |
| **RSK-02** | Security | Log-injection attacks (stored XSS or CSV formula injection) via untrusted logs. | Medium | High | DOM updates restricted to `textContent` / `el()` helper; CSV export sanitizes leading formula triggers (`=`, `+`, `-`, `@`). | Common / UI |
| **RSK-03** | Scope / Academic | Misrepresenting rule-based logic as AI/ML or sample data as live AWS monitoring. | Medium | Medium | Strict adherence to approved naming: UI banners and badges explicitly state "Rule-Based Detection" and "SAMPLE / SIMULATED". | All Modules |
| **RSK-04** | Operational | Database unavailability during local automated test execution. | Low | High | Full support for in-memory H2 database under the `test` profile. Real MySQL used for dev and production runs. | Data / Persistence |
| **RSK-05** | Performance | Ingestion overload or unbounded memory growth from large log uploads. | Medium | Medium | Strict file size limit (5MB), row budget (5000 records max), bad-row abort threshold (>20%), and streaming parsers. | Log Ingestion |
