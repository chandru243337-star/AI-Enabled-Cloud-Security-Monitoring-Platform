package com.cloudsec.monitor;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.correlation.CorrelationService;
import com.cloudsec.monitor.correlation.CorrelationService.SeverityModel;
import com.cloudsec.monitor.correlation.SecurityEvent;
import com.cloudsec.monitor.correlation.SecurityEventRepository;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.logs.CloudLog;
import com.cloudsec.monitor.logs.CloudLogRepository;
import com.cloudsec.monitor.reports.ReportController.CsvExporter;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class PlatformIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired CloudLogRepository logRepository;
    @Autowired CorrelationService correlationService;
    @Autowired FindingRepository findingRepository;
    @Autowired SecurityEventRepository eventRepository;

    @Nested
    class HealthTests {

        @Test
        void healthEndpoint_returnsUpWithExpectedFields() throws Exception {
            mockMvc.perform(get("/api/health"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("UP"))
                    .andExpect(jsonPath("$.app").exists())
                    .andExpect(jsonPath("$.version").exists())
                    .andExpect(jsonPath("$.time").exists())
                    .andExpect(jsonPath("$.database").exists());
        }

        @Test
        void staticIndex_isServedAtRoot() throws Exception {
            mockMvc.perform(get("/index.html"))
                    .andExpect(status().isOk());
        }
    }

    @Nested
    class DashboardAndReportTests {

        @Test
        void csvExporter_neutralizes_formula_injection() {
            assertThat(CsvExporter.escapeCell("=CMD|'/C calc'!A0")).isEqualTo("'=CMD|'/C calc'!A0");
            assertThat(CsvExporter.escapeCell("+1+1")).isEqualTo("'+1+1");
            assertThat(CsvExporter.escapeCell("-2+3")).isEqualTo("'-2+3");
            assertThat(CsvExporter.escapeCell("@SUM(A1:A2)")).isEqualTo("'@SUM(A1:A2)");
            assertThat(CsvExporter.escapeCell("normal, text")).isEqualTo("\"normal, text\"");
        }

        @Test
        @WithMockUser(roles = {"USER"})
        void dashboard_summary_and_csv_export_succeed() throws Exception {
            mockMvc.perform(get("/api/dashboard/summary"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.provenance").value("SAMPLE"))
                    .andExpect(jsonPath("$.totalLogs").exists());

            mockMvc.perform(get("/api/reports/findings.csv"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Type", Matchers.containsString("text/csv")));
        }
    }

    @Nested
    class AssistantTests {

        @Test
        @WithMockUser(roles = {"USER"})
        void status_returns_fallback_mode() throws Exception {
            mockMvc.perform(get("/api/assistant/status"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.mode").value("FALLBACK"))
                    .andExpect(jsonPath("$.providerConfigured").value(false));
        }

        @Test
        @WithMockUser(roles = {"USER"})
        void ask_summary_and_unknown_return_grounded_answers() throws Exception {
            mockMvc.perform(post("/api/assistant/ask")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"question\":\"Give me a summary\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.mode").value("FALLBACK"))
                    .andExpect(jsonPath("$.answer").value(Matchers.containsString("Platform summary")));

            mockMvc.perform(post("/api/assistant/ask")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"question\":\"What is the weather on Mars?\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.answer").value(Matchers.containsString("I don't have data on that")));
        }

        @Test
        @WithMockUser(roles = {"USER"})
        void ask_over_500_chars_returns_400() throws Exception {
            String tooLong = "a".repeat(501);
            mockMvc.perform(post("/api/assistant/ask")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"question\":\"" + tooLong + "\"}")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());
        }
    }

    @Nested
    class NetworkAnalysisTests {

        @BeforeEach
        void setUp() {
            logRepository.deleteAll();
        }

        private CloudLog flow(String src, String dst, int port, String proto, Long bytes, Long packets, Outcome outcome, String hash) {
            CloudLog c = new CloudLog();
            c.setSourceType("VPC_FLOW");
            c.setProvenance(Provenance.SAMPLE);
            c.setEventCategory(EventCategory.NETWORK_FLOW);
            c.setEventName("NetworkFlow");
            c.setEventTime(Instant.parse("2026-03-10T12:00:00Z"));
            c.setIngestedAt(Instant.now());
            c.setSourceIp(src);
            c.setDestIp(dst);
            c.setDestPort(port);
            c.setProtocol(proto);
            c.setBytes(bytes);
            c.setPackets(packets);
            c.setOutcome(outcome);
            c.setSeverity(Severity.INFO);
            c.setDedupeHash(hash);
            return c;
        }

        @Test
        @WithMockUser(roles = {"USER"})
        void summary_computes_totals_talkers_protocols_and_ignores_non_flow() throws Exception {
            logRepository.save(flow("10.0.1.20", "198.51.100.200", 443, "6", 1000L, 10L, Outcome.ALLOWED, "f1"));
            logRepository.save(flow("203.0.113.99", "10.0.1.15", 22, "6", 200L, 2L, Outcome.DENIED, "f2"));

            CloudLog ct = new CloudLog();
            ct.setSourceType("CLOUDTRAIL");
            ct.setProvenance(Provenance.SAMPLE);
            ct.setEventCategory(EventCategory.AUTHENTICATION);
            ct.setEventTime(Instant.parse("2026-03-10T12:00:00Z"));
            ct.setIngestedAt(Instant.now());
            ct.setOutcome(Outcome.SUCCESS);
            ct.setSeverity(Severity.INFO);
            ct.setDedupeHash("ct1");
            logRepository.save(ct);

            mockMvc.perform(get("/api/network/summary"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalFlows").value(2))
                    .andExpect(jsonPath("$.totalBytes").value(1200))
                    .andExpect(jsonPath("$.totalPackets").value(12))
                    .andExpect(jsonPath("$.allowedCount").value(1))
                    .andExpect(jsonPath("$.deniedCount").value(1))
                    .andExpect(jsonPath("$.topTalkers[0].sourceIp").value("10.0.1.20"))
                    .andExpect(jsonPath("$.protocolDistribution[0].protocol").value("TCP"));
        }

        @Test
        @WithMockUser(roles = {"USER"})
        void missing_bytes_yields_null_metrics_and_no_fabricated_values() throws Exception {
            logRepository.save(flow("10.0.1.5", "10.0.1.6", 80, "6", null, null, Outcome.ALLOWED, "f-nobytes"));

            mockMvc.perform(get("/api/network/summary"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.totalFlows").value(1))
                    .andExpect(jsonPath("$.totalBytes").value(nullValue()))
                    .andExpect(jsonPath("$.totalPackets").value(nullValue()))
                    .andExpect(jsonPath("$.topTalkers").value(nullValue()))
                    .andExpect(jsonPath("$.bytesPerHour").value(nullValue()));
        }
    }

    @Nested
    class CorrelationTests {

        @BeforeEach
        void setUp() {
            eventRepository.deleteAll();
            findingRepository.deleteAll();
        }

        private Finding makeFinding(String ruleId, String category, Severity sev, String entityKey, String related, Instant t) {
            Finding f = new Finding();
            f.setRuleId(ruleId);
            f.setCategory(category);
            f.setSeverity(sev);
            f.setTitle(ruleId + " on " + entityKey);
            f.setEntityType("IP");
            f.setEntityKey(entityKey);
            f.setRelatedKeys(related);
            f.setFirstSeen(t);
            f.setLastSeen(t.plus(2, ChronoUnit.MINUTES));
            f.setActive(true);
            f.setProvenance(Provenance.SAMPLE);
            f.setDedupeKey(ruleId + "|" + entityKey + "|" + System.nanoTime());
            f.setCreatedAt(Instant.now());
            f.setUpdatedAt(Instant.now());
            return findingRepository.save(f);
        }

        @Test
        void shared_key_within_30m_merges_and_3_rules_escalates_severity() {
            Instant t = Instant.parse("2026-03-10T10:00:00Z");
            makeFinding("INTR-001", "INTRUSION", Severity.MEDIUM, "ip:203.0.113.50", "actor:alice", t);
            makeFinding("INTR-003", "INTRUSION", Severity.HIGH, "ip:203.0.113.50", "actor:alice", t.plus(5, ChronoUnit.MINUTES));
            makeFinding("INTR-006", "INTRUSION", Severity.HIGH, "ip:203.0.113.50", null, t.plus(10, ChronoUnit.MINUTES));

            int count = correlationService.correlateDetectionFindings(30);
            assertThat(count).isEqualTo(1);
            List<SecurityEvent> events = eventRepository.findAll();
            assertThat(events).hasSize(1);
            assertThat(events.get(0).getSeverity()).isEqualTo(Severity.CRITICAL);
            assertThat(events.get(0).getFindingCount()).isEqualTo(3);

            correlationService.correlateDetectionFindings(30);
            assertThat(eventRepository.findAll()).hasSize(1);
        }

        @Test
        void findings_31_minutes_apart_are_not_merged() {
            Instant t = Instant.parse("2026-03-10T10:00:00Z");
            makeFinding("INTR-001", "INTRUSION", Severity.MEDIUM, "ip:203.0.113.50", null, t);
            makeFinding("INTR-006", "INTRUSION", Severity.HIGH, "ip:203.0.113.50", null, t.plus(35, ChronoUnit.MINUTES));

            int count = correlationService.correlateDetectionFindings(30);
            assertThat(count).isEqualTo(2);
            assertThat(eventRepository.findAll()).hasSize(2);
        }

        @Test
        void r3_escalation_with_active_high_cspm_finding_on_shared_resource_key() {
            Instant t = Instant.parse("2026-03-10T10:00:00Z");
            makeFinding("CSPM-001", "CSPM", Severity.HIGH, "resource:csm-public-assets", null, t);
            makeFinding("INTR-007", "INTRUSION", Severity.MEDIUM, "actor:bob", "resource:csm-public-assets", t);

            correlationService.correlateDetectionFindings(30);
            List<SecurityEvent> events = eventRepository.findAll();
            assertThat(events).hasSize(1);
            assertThat(events.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        }

        @Test
        void severity_model_caps_at_critical() {
            SeverityModel.Result res = SeverityModel.calculate(Severity.CRITICAL, 4, true);
            assertThat(res.severity()).isEqualTo(Severity.CRITICAL);
        }
    }
}
