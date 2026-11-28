package com.cloudsec.monitor.incidents;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.common.AlertStatus;
import com.cloudsec.monitor.common.IncidentStatus;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import org.junit.jupiter.api.BeforeEach;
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
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class IncidentServiceTest {

    @Autowired MockMvc mockMvc;
    @Autowired IncidentService incidentService;
    @Autowired IncidentRepository incidentRepository;
    @Autowired AlertRepository alertRepository;

    @BeforeEach
    void setUp() {
        incidentRepository.deleteAll();
        alertRepository.deleteAll();
    }

    private Alert makeAlert(Severity sev) {
        Alert a = new Alert();
        a.setTitle("Alert " + sev);
        a.setSeverity(sev);
        a.setStatus(AlertStatus.NEW);
        a.setProvenance(Provenance.SAMPLE);
        a.setCreatedAt(Instant.now());
        a.setUpdatedAt(Instant.now());
        return alertRepository.save(a);
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void create_incident_links_alerts_sets_highest_severity_and_moves_to_in_progress() throws Exception {
        Alert a1 = makeAlert(Severity.MEDIUM);
        Alert a2 = makeAlert(Severity.CRITICAL);

        Incident inc = incidentService.createIncident(
                new IncidentService.CreateIncidentRequest("Brute force incident", "Desc", List.of(a1.getId(), a2.getId()), "alice"),
                "admin");

        assertThat(inc.getSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(inc.getStatus()).isEqualTo(IncidentStatus.OPEN);
        assertThat(alertRepository.findById(a1.getId()).orElseThrow().getStatus()).isEqualTo(AlertStatus.IN_PROGRESS);

        // Linking already-linked alert -> 409 Conflict
        mockMvc.perform(post("/api/incidents")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Dup\",\"alertIds\":[" + a1.getId() + "]}")
                        .with(csrf()))
                .andExpect(status().isConflict());
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    void status_flow_enforces_valid_transitions_and_closed_is_final() throws Exception {
        Alert a1 = makeAlert(Severity.HIGH);
        Incident inc = incidentService.createIncident(
                new IncidentService.CreateIncidentRequest("Test", null, List.of(a1.getId()), null),
                "admin");

        // OPEN -> RESOLVED directly -> 409
        mockMvc.perform(patch("/api/incidents/" + inc.getId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"RESOLVED\"}")
                        .with(csrf()))
                .andExpect(status().isConflict());

        // OPEN -> INVESTIGATING -> CONTAINED -> RESOLVED -> CLOSED
        incidentService.updateStatus(inc.getId(), IncidentStatus.INVESTIGATING, "admin");
        incidentService.updateStatus(inc.getId(), IncidentStatus.CONTAINED, "admin");
        incidentService.updateStatus(inc.getId(), IncidentStatus.RESOLVED, "admin");
        Incident closed = incidentService.updateStatus(inc.getId(), IncidentStatus.CLOSED, "admin");
        assertThat(closed.getClosedAt()).isNotNull();

        // CLOSED -> INVESTIGATING -> 409
        mockMvc.perform(patch("/api/incidents/" + inc.getId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"INVESTIGATING\"}")
                        .with(csrf()))
                .andExpect(status().isConflict());
    }
}
