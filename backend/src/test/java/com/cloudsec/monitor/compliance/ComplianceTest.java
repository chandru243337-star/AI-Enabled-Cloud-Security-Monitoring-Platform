package com.cloudsec.monitor.compliance;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Tests for NIST CSF 2.0 compliance checklist (Task 02.4).
 * Verifies: seed loads idempotently, score math, role enforcement, validation.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class ComplianceTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    NistControlRepository repository;

    // ---- Seed & persistence ---------------------------------------------

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void seed_loads_22_controls_on_startup() throws Exception {
        mockMvc.perform(get("/api/compliance/controls"))
                .andExpect(status().isOk())
                // 6 functions present
                .andExpect(jsonPath("$.GV", hasSize(6)))
                .andExpect(jsonPath("$.ID", hasSize(3)))
                .andExpect(jsonPath("$.PR", hasSize(5)))
                .andExpect(jsonPath("$.DE", hasSize(2)))
                .andExpect(jsonPath("$.RS", hasSize(4)))
                .andExpect(jsonPath("$.RC", hasSize(2)));
    }

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void seed_is_idempotent_total_always_22() throws Exception {
        // Count directly in repository
        long count = repository.count();
        assertThat(count).isEqualTo(22);

        // All controls default to NOT_ASSESSED
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        assertThat(all).allMatch(c -> "NOT_ASSESSED".equals(c.getStatus()));
    }

    // ---- Summary / score math -------------------------------------------

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void summary_all_not_assessed_gives_zero_percent() throws Exception {
        mockMvc.perform(get("/api/compliance/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalControls").value(22))
                .andExpect(jsonPath("$.completionPercent").value(0.0))
                .andExpect(jsonPath("$.notAssessed").value(22))
                .andExpect(jsonPath("$.implemented").value(0))
                .andExpect(jsonPath("$.gaps", hasSize(22)));
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void score_implemented_one_control_raises_percent() throws Exception {
        // Find GV.OC and mark IMPLEMENTED
        NistControl ctrl = repository.findByCode("GV.OC")
                .orElseThrow(() -> new AssertionError("GV.OC not found"));

        mockMvc.perform(put("/api/compliance/controls/" + ctrl.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"IMPLEMENTED\",\"evidence\":\"Documented in governance charter.\",\"notes\":\"\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("IMPLEMENTED"));

        // 1 of 22 implemented = 1/22 * 100 = 4.5%
        mockMvc.perform(get("/api/compliance/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.implemented").value(1))
                .andExpect(jsonPath("$.completionPercent").value(4.5))
                .andExpect(jsonPath("$.gaps", hasSize(21)));
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void score_partial_counts_as_half() throws Exception {
        NistControl ctrl = repository.findByCode("ID.RA")
                .orElseThrow(() -> new AssertionError("ID.RA not found"));

        mockMvc.perform(put("/api/compliance/controls/" + ctrl.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"PARTIAL\"}")
                        .with(csrf()))
                .andExpect(status().isOk());

        // 0.5 / 22 * 100 = 2.3% (rounded to 1 decimal)
        mockMvc.perform(get("/api/compliance/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.partial").value(1))
                .andExpect(jsonPath("$.completionPercent").value(2.3));
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void all_implemented_gives_100_percent() throws Exception {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        for (NistControl c : all) {
            mockMvc.perform(put("/api/compliance/controls/" + c.getId())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"IMPLEMENTED\"}")
                            .with(csrf()))
                    .andExpect(status().isOk());
        }

        mockMvc.perform(get("/api/compliance/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.completionPercent").value(100.0))
                .andExpect(jsonPath("$.implemented").value(22))
                .andExpect(jsonPath("$.gaps", hasSize(0)));
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void function_score_calculated_per_function() throws Exception {
        // Mark all GV controls (6) as IMPLEMENTED → GV should be 100%
        List<NistControl> gvControls = repository.findAllByOrderByFunctionCodeAscCodeAsc()
                .stream().filter(c -> "GV".equals(c.getFunctionCode())).toList();
        for (NistControl c : gvControls) {
            mockMvc.perform(put("/api/compliance/controls/" + c.getId())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"IMPLEMENTED\"}")
                            .with(csrf()))
                    .andExpect(status().isOk());
        }

        mockMvc.perform(get("/api/compliance/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.byFunction[?(@.functionCode == 'GV')].completionPercent", hasItem(100.0)))
                .andExpect(jsonPath("$.byFunction[?(@.functionCode == 'ID')].completionPercent", hasItem(0.0)));
    }

    // ---- Role enforcement -----------------------------------------------

    @Test
    @WithMockUser(username = "user", roles = {"USER"})
    void user_cannot_update_control_gets_403() throws Exception {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        Long id = all.get(0).getId();

        mockMvc.perform(put("/api/compliance/controls/" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"IMPLEMENTED\"}")
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }

    @Test
    void unauthenticated_cannot_read_controls() throws Exception {
        mockMvc.perform(get("/api/compliance/controls"))
                .andExpect(status().isUnauthorized());
    }

    // ---- Validation -----------------------------------------------------

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void invalid_status_returns_400() throws Exception {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        Long id = all.get(0).getId();

        mockMvc.perform(put("/api/compliance/controls/" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INVALID_STATUS\"}")
                        .with(csrf()))
                .andExpect(status().isBadRequest());
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void evidence_over_1000_chars_returns_400() throws Exception {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        Long id = all.get(0).getId();
        String tooLong = "x".repeat(1001);

        mockMvc.perform(put("/api/compliance/controls/" + id)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"IMPLEMENTED\",\"evidence\":\"" + tooLong + "\"}")
                        .with(csrf()))
                .andExpect(status().isBadRequest());
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void unknown_id_returns_404() throws Exception {
        mockMvc.perform(put("/api/compliance/controls/999999")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"IMPLEMENTED\"}")
                        .with(csrf()))
                .andExpect(status().isNotFound());
    }

    // ---- Persistence across context reload ------------------------------

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void update_persists_evidence_and_notes() throws Exception {
        NistControl ctrl = repository.findByCode("PR.DS")
                .orElseThrow(() -> new AssertionError("PR.DS not found"));

        mockMvc.perform(put("/api/compliance/controls/" + ctrl.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"PARTIAL\",\"evidence\":\"AES-256 enabled on RDS.\",\"notes\":\"S3 pending.\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidence").value("AES-256 enabled on RDS."))
                .andExpect(jsonPath("$.notes").value("S3 pending."))
                .andExpect(jsonPath("$.status").value("PARTIAL"));

        // Verify repository reflects the update
        NistControl reloaded = repository.findByCode("PR.DS").orElseThrow();
        assertThat(reloaded.getEvidence()).isEqualTo("AES-256 enabled on RDS.");
        assertThat(reloaded.getNotes()).isEqualTo("S3 pending.");
    }
}
