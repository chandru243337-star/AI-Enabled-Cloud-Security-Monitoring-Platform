# Project Decisions Log

This log records all technical, architectural, and operational choices made during the build.

| Decision ID | Date | Topic | Choice | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **DEC-001** | 2026-11-28 | Java Compilation Target | Java 17 Bytecode Release (`<maven.compiler.release>17</maven.compiler.release>`) | Host has JDK 26 installed; targeting 17 ensures runtime portability and strict compatibility with Spring Boot 3.5.x and [BUILD_SPEC.txt [S3.1]](file:///d:/project%20files/BUILD_SPEC.txt#L193). |
| **DEC-002** | 2026-11-28 | Maven Tooling | Apache Maven Daemon (`mvnd`) + Maven Wrapper (`mvnw.cmd`) | Utilizes the verified local Maven installation path provided while maintaining portability via the standard wrapper. |
| **DEC-003** | 2026-11-28 | Package Structure | Feature-based packaging under `com.cloudsec.monitor` | Grouping classes by feature keeps context window and Graphify navigation clean, local, and token-lean. |
| **DEC-004** | 2026-11-28 | State & Auth Strategy | Stateful Server Session (JSESSIONID) + CSRF Cookie-to-Header | Standard Spring Security 6 session-based architecture with HttpOnly and SameSite protection, avoiding stateless JWT overhead. |
| **DEC-005** | 2026-11-28 | Response Safety | Mandatory Simulation Guard (`RESPONSE_SAFE_TEST_MODE=true`) | Guarantees zero risk of external system disruption; all response actions remain mock and reversible. |
| **DEC-006** | 2026-11-28 | NIST CSF 2.0 Control Names | Original one-sentence descriptions and recommended actions used | Spec §7.4 forbids copying NIST text; all 22 rows are original wording. Category names verified against NIST Cybersecurity Framework 2.0 (2024) official document. |
