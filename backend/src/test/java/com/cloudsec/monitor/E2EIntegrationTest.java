package com.cloudsec.monitor;

import com.cloudsec.monitor.alerts.AlertService;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.response.ResponseActionRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-End Integration Test (Task 05.1 & 05.2):
 * Full pipeline: Upload CloudTrail scenarios -> Run Detection -> Correlate ->
 * Generate Alerts -> Create Incident -> Propose/Approve Simulated Response ->
 * Query Assistant -> Export CSV.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class E2EIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired AlertService alertService;
    @Autowired AlertRepository alertRepository;
    @Autowired IncidentRepository incidentRepository;
    @Autowired ResponseActionRepository responseRepository;

    private byte[] readSample(String name) throws Exception {
        Path p = Path.of("..", "sample-data", name);
        if (!Files.exists(p)) p = Path.of("sample-data", name);
        return Files.readAllBytes(p);
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void full_pipeline_walkthrough() throws Exception {
        // 1. Upload CloudTrail scenarios
        MockMultipartFile ctFile = new MockMultipartFile(
                "file", "cloudtrail_scenarios.json", "application/json",
                readSample("cloudtrail_scenarios.json"));
        mockMvc.perform(multipart("/api/logs/upload")
                        .file(ctFile)
                        .param("sourceType", "CLOUDTRAIL")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accepted").value(212));

        // 2. Run Detection
        mockMvc.perform(post("/api/detections/run")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"scope\":\"ALL\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.findingsCreated", greaterThan(0)))
                .andExpect(jsonPath("$.eventsCreated", greaterThan(0)));

        // 3. Verify Alerts were generated during detection run (Bug 10 fix: generateAlertsFromEvents
        //    is now called by DetectionRunService.runDetection(), so calling it again returns 0 for
        //    already-existing alerts. Assert that alerts exist in the repository instead.)
        long alertCount = alertRepository.count();
        org.assertj.core.api.Assertions.assertThat(alertCount).isGreaterThan(0);

        Long firstAlertId = alertRepository.findAll().get(0).getId();

        // 4. Create Incident from Alert
        mockMvc.perform(post("/api/incidents")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"E2E Security Incident\",\"alertIds\":[" + firstAlertId + "]}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("OPEN"));

        Long incId = incidentRepository.findAll().get(0).getId();

        // 5. Propose & Approve Simulated Response
        mockMvc.perform(post("/api/response-actions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"actionType\":\"BLOCK_IP_SIM\",\"targetValue\":\"203.0.113.50\",\"incidentId\":" + incId + ",\"reason\":\"E2E brute force containment\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PROPOSED"));

        Long actId = responseRepository.findAll().get(0).getId();
        mockMvc.perform(post("/api/response-actions/" + actId + "/approve")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmSimulation\":true,\"note\":\"E2E approved\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("EXECUTED_SIM"));

        // 6. Query Grounded Assistant
        mockMvc.perform(post("/api/assistant/ask")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"question\":\"Give me a summary\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.answer").value(containsString("Platform summary")));

        // 7. Export CSV & Dashboard
        mockMvc.perform(get("/api/dashboard/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeFindings", greaterThan(0)));

        mockMvc.perform(get("/api/reports/findings.csv"))
                .andExpect(status().isOk());
    }
}
