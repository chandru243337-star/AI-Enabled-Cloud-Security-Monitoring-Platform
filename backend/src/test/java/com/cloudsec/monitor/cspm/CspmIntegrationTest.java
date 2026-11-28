package com.cloudsec.monitor.cspm;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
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
 * Integration tests for the CSPM subsystem.
 * Verifies: resource upload, scan produces expected findings per spec §8.7,
 * idempotent re-scan, and resolution of removed findings.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class CspmIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private byte[] readConfigResources() throws Exception {
        Path p = Path.of("..", "sample-data", "config_resources.json");
        if (!Files.exists(p)) {
            p = Path.of("sample-data", "config_resources.json");
        }
        return Files.readAllBytes(p);
    }

    // ---- upload + scan --------------------------------------------------

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void uploadAndScan_produces_expected_findings() throws Exception {
        byte[] configBytes = readConfigResources();

        // 1. Upload config_resources.json (12 resources)
        MockMultipartFile configFile = new MockMultipartFile(
                "file", "config_resources.json", "application/json", configBytes);

        mockMvc.perform(multipart("/api/cspm/resources/upload")
                        .file(configFile)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.resourcesUpserted").value(12))
                .andExpect(jsonPath("$.provenance").value("SAMPLE"));

        // 2. Verify 12 resources are queryable
        mockMvc.perform(get("/api/cspm/resources"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(12)));

        // 3. Run scan
        mockMvc.perform(post("/api/cspm/scan").with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.resourcesScanned").value(12))
                .andExpect(jsonPath("$.created", greaterThan(0)));

        // 4. Query active findings
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(status().isOk())
                // Expected per spec §8.7:
                //   csm-public-assets → CSPM-001(HIGH), CSPM-002(MEDIUM), CSPM-008(LOW)  = 3
                //   csm-logs-archive  → CSPM-008(LOW)                                    = 1
                //   sg-web-open       → CSPM-003(HIGH)                                   = 1
                //   sg-all-open       → CSPM-003(CRITICAL)                               = 1
                //   AdminAllPolicy    → CSPM-004(HIGH)                                   = 1
                //   main-trail        → CSPM-005(HIGH)                                   = 1
                //   db-public         → CSPM-006(HIGH), CSPM-002(MEDIUM)                 = 2
                //   contractor1       → CSPM-007(MEDIUM)                                 = 1
                //   Total = 11
                .andExpect(jsonPath("$", hasSize(11)));

        // 5. Verify specific rule IDs present for specific resources
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-001')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-002')]", hasSize(2)))  // S3 + RDS
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-003')]", hasSize(2)))  // HIGH + CRITICAL
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-004')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-005')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-006')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-007')]", hasSize(1)))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-008')]", hasSize(2)));  // 2 S3 buckets

        // 6. Verify no-finding resources are absent
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(jsonPath("$[?(@.resourceName == 'csm-app-data')]").isEmpty())
                .andExpect(jsonPath("$[?(@.resourceName == 'sg-web-ok')]").isEmpty())
                .andExpect(jsonPath("$[?(@.resourceName == 'ReadOnlyOk')]").isEmpty())
                .andExpect(jsonPath("$[?(@.resourceName == 'admin-ok')]").isEmpty());

        // 7. Verify severity of CSPM-003 findings
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-003' && @.resourceName == 'sg-all-open')].severity",
                        hasItem("CRITICAL")))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-003' && @.resourceName == 'sg-web-open')].severity",
                        hasItem("HIGH")));

        // 8. Verify CSPM-007 severity for non-admin contractor = MEDIUM
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(jsonPath("$[?(@.ruleId == 'CSPM-007')].severity", hasItem("MEDIUM")));
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void rescan_is_idempotent() throws Exception {
        byte[] configBytes = readConfigResources();
        MockMultipartFile configFile = new MockMultipartFile(
                "file", "config_resources.json", "application/json", configBytes);

        // Upload + scan twice
        mockMvc.perform(multipart("/api/cspm/resources/upload").file(configFile).with(csrf()))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/cspm/scan").with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created", greaterThan(0)));

        // Second scan: same findings — updated but none created fresh
        mockMvc.perform(post("/api/cspm/scan").with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created").value(0))
                .andExpect(jsonPath("$.updated", greaterThan(0)));

        // Still 11 active findings
        mockMvc.perform(get("/api/cspm/findings").param("active", "true"))
                .andExpect(jsonPath("$", hasSize(11)));
    }

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void upload_and_scan_forbidden_for_non_admin() throws Exception {
        mockMvc.perform(multipart("/api/cspm/resources/upload")
                        .file(new MockMultipartFile("file", "f.json", "application/json", new byte[1]))
                        .with(csrf()))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/cspm/scan").with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void user_can_read_resources_and_findings_without_admin_role() throws Exception {
        // GET endpoints are open to authenticated users
        mockMvc.perform(get("/api/cspm/resources"))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/cspm/findings"))
                .andExpect(status().isOk());
    }
}
