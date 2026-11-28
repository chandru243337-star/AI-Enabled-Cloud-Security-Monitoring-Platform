package com.cloudsec.monitor.network;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import com.cloudsec.monitor.logs.CloudLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class NetworkAnalysisTest {

    @Autowired MockMvc mockMvc;
    @Autowired CloudLogRepository logRepository;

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

        // Non-flow CloudTrail log should be ignored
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
