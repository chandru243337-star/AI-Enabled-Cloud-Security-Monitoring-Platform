package com.cloudsec.monitor.findings;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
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
import java.time.temporal.ChronoUnit;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Tests for GET /api/findings and GET /api/findings/{id} (Task 02.5).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class FindingApiTest {

    @Autowired MockMvc mockMvc;
    @Autowired FindingRepository findingRepository;

    @BeforeEach
    void seedFindings() {
        findingRepository.deleteAll();
        findingRepository.save(makeFinding("CSPM-001", "CSPM", Severity.HIGH, "S3 bucket public", "resource:bucket-a", true, "bucket-a"));
        findingRepository.save(makeFinding("CSPM-003", "CSPM", Severity.CRITICAL, "Open ingress all ports", "resource:sg-all", true, "sg-all"));
        findingRepository.save(makeFinding("CSPM-007", "CSPM", Severity.MEDIUM, "IAM MFA disabled", "resource:contractor1", true, "contractor1"));
        findingRepository.save(makeFinding("ANOM-001", "AUTHENTICATION", Severity.HIGH, "Brute force login alice", "user:alice", false, null));
        findingRepository.save(makeFinding("INTR-002", "AUTHORIZATION", Severity.MEDIUM, "Repeated access denied", "user:dev-svc", true, null));
    }

    private Finding makeFinding(String ruleId, String category, Severity severity,
                                String title, String entityKey, boolean active, String resourceName) {
        Finding f = new Finding();
        f.setRuleId(ruleId);
        f.setCategory(category);
        f.setSeverity(severity);
        f.setTitle(title);
        f.setEntityKey(entityKey);
        f.setEntityType("RESOURCE");
        f.setActive(active);
        f.setResourceName(resourceName);
        f.setProvenance(Provenance.SAMPLE);
        f.setDedupeKey(ruleId + "|" + entityKey + "|" + System.nanoTime());
        Instant now = Instant.now();
        f.setFirstSeen(now);
        f.setLastSeen(now);
        f.setCreatedAt(now);
        f.setUpdatedAt(now);
        return f;
    }

    // ---- Auth guard ----------------------------------------------------

    @Test
    void unauthenticated_cannot_read_findings() throws Exception {
        mockMvc.perform(get("/api/findings"))
                .andExpect(status().isUnauthorized());
    }

    // ---- No filters: all 5 ------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void no_filter_returns_all_findings_paginated() throws Exception {
        mockMvc.perform(get("/api/findings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(5))
                .andExpect(jsonPath("$.content", hasSize(5)));
    }

    // ---- Category filter ---------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_by_category_cspm_returns_3() throws Exception {
        mockMvc.perform(get("/api/findings").param("category", "CSPM"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(3))
                .andExpect(jsonPath("$.content[*].category", everyItem(equalTo("CSPM"))));
    }

    // ---- Severity filter ---------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_by_severity_high_returns_2() throws Exception {
        mockMvc.perform(get("/api/findings").param("severity", "HIGH"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_by_severity_critical_returns_1() throws Exception {
        mockMvc.perform(get("/api/findings").param("severity", "CRITICAL"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ruleId").value("CSPM-003"));
    }

    // ---- RuleId filter -----------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_by_ruleId_returns_matching() throws Exception {
        mockMvc.perform(get("/api/findings").param("ruleId", "cspm-007"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ruleId").value("CSPM-007"));
    }

    // ---- Active filter -----------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_active_true_returns_4() throws Exception {
        mockMvc.perform(get("/api/findings").param("active", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(4));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_active_false_returns_1_resolved() throws Exception {
        mockMvc.perform(get("/api/findings").param("active", "false"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ruleId").value("ANOM-001"));
    }

    // ---- Entity filter -----------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void filter_by_entity_partial_match() throws Exception {
        mockMvc.perform(get("/api/findings").param("entity", "alice"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
    }

    // ---- Title search (q) -------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void title_search_returns_matching() throws Exception {
        mockMvc.perform(get("/api/findings").param("q", "brute force"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ruleId").value("ANOM-001"));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void wildcard_injection_returns_zero_or_all_safely() throws Exception {
        // SQL wildcard should be safely escaped
        mockMvc.perform(get("/api/findings").param("q", "%"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));
    }

    // ---- Combined filters -------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void combined_category_and_severity_filter() throws Exception {
        mockMvc.perform(get("/api/findings")
                        .param("category", "CSPM")
                        .param("severity", "HIGH"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].ruleId").value("CSPM-001"));
    }

    // ---- Detail endpoint --------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void get_finding_by_id_returns_full_detail() throws Exception {
        Finding saved = findingRepository.findAll().get(0);
        mockMvc.perform(get("/api/findings/" + saved.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(saved.getId()))
                .andExpect(jsonPath("$.ruleId").value(saved.getRuleId()));
    }

    @Test
    @WithMockUser(roles = {"USER"})
    void get_finding_by_nonexistent_id_returns_404() throws Exception {
        mockMvc.perform(get("/api/findings/999999"))
                .andExpect(status().isNotFound());
    }

    // ---- Pagination --------------------------------------------------

    @Test
    @WithMockUser(roles = {"USER"})
    void pagination_page_size_1_gives_5_pages() throws Exception {
        mockMvc.perform(get("/api/findings").param("size", "1").param("page", "0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(5))
                .andExpect(jsonPath("$.totalPages").value(5))
                .andExpect(jsonPath("$.content", hasSize(1)));
    }
}
