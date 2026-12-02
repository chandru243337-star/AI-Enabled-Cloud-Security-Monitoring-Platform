package com.cloudsec.monitor;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.alerts.AlertService;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.IncidentStatus;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.correlation.SecurityEvent;
import com.cloudsec.monitor.correlation.SecurityEventRepository;
import com.cloudsec.monitor.incidents.Incident;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.incidents.IncidentService;
import com.cloudsec.monitor.response.ResponseActionRepository;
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
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class SecOpsIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired AlertService alertService;
    @Autowired AlertRepository alertRepository;
    @Autowired SecurityEventRepository eventRepository;
    @Autowired IncidentService incidentService;
    @Autowired IncidentRepository incidentRepository;
    @Autowired ResponseActionRepository responseActionRepository;

    @Nested
    class AlertTests {

        @BeforeEach
        void setUp() {
            alertRepository.deleteAll();
            eventRepository.deleteAll();
        }

        private SecurityEvent makeEvent(Severity sev, String key) {
            SecurityEvent ev = new SecurityEvent();
            ev.setTitle("Test event " + key);
            ev.setSeverity(sev);
            ev.setEntityKey(key);
            ev.setWindowStart(Instant.now());
            ev.setWindowEnd(Instant.now());
            ev.setFindingCount(1);
            ev.setRuleIdsCsv("INTR-001");
            ev.setProvenance(Provenance.SAMPLE);
            ev.setDedupeKey("ev-" + key + "-" + System.nanoTime());
            ev.setCreatedAt(Instant.now());
            ev.setUpdatedAt(Instant.now());
            return eventRepository.save(ev);
        }

        @Test
        void one_alert_per_event_and_escalation_updates_existing() {
            SecurityEvent ev = makeEvent(Severity.MEDIUM, "ip:203.0.113.50");
            int c1 = alertService.generateAlertsFromEvents();
            assertThat(c1).isEqualTo(1);
            assertThat(alertRepository.findAll()).hasSize(1);

            ev.setSeverity(Severity.CRITICAL);
            eventRepository.save(ev);
            int c2 = alertService.generateAlertsFromEvents();
            assertThat(c2).isEqualTo(0);
            assertThat(alertRepository.findAll()).hasSize(1);
            assertThat(alertRepository.findAll().get(0).getSeverity()).isEqualTo(Severity.CRITICAL);
        }

        @Test
        void min_severity_filters_out_info_events() {
            makeEvent(Severity.INFO, "ip:10.0.0.1");
            int created = alertService.generateAlertsFromEvents();
            assertThat(created).isEqualTo(0);
        }

        @Test
        @WithMockUser(username = "analyst", roles = {"USER"})
        void user_can_transition_valid_status_and_invalid_returns_409() throws Exception {
            makeEvent(Severity.HIGH, "ip:203.0.113.99");
            alertService.generateAlertsFromEvents();
            Alert a = alertRepository.findAll().get(0);

            mockMvc.perform(patch("/api/alerts/" + a.getId() + "/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"ACKNOWLEDGED\",\"comment\":\"Investigating\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));

            mockMvc.perform(patch("/api/alerts/" + a.getId() + "/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"NEW\"}")
                            .with(csrf()))
                    .andExpect(status().isConflict());
        }
    }

    @Nested
    class IncidentTests {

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

            mockMvc.perform(patch("/api/incidents/" + inc.getId() + "/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"RESOLVED\"}")
                            .with(csrf()))
                    .andExpect(status().isConflict());

            incidentService.updateStatus(inc.getId(), IncidentStatus.INVESTIGATING, "admin");
            incidentService.updateStatus(inc.getId(), IncidentStatus.CONTAINED, "admin");
            incidentService.updateStatus(inc.getId(), IncidentStatus.RESOLVED, "admin");
            Incident closed = incidentService.updateStatus(inc.getId(), IncidentStatus.CLOSED, "admin");
            assertThat(closed.getClosedAt()).isNotNull();

            mockMvc.perform(patch("/api/incidents/" + inc.getId() + "/status")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"INVESTIGATING\"}")
                            .with(csrf()))
                    .andExpect(status().isConflict());
        }
    }

    @Nested
    class ResponseActionTests {

        @BeforeEach
        void setUp() {
            responseActionRepository.deleteAll();
        }

        @Test
        @WithMockUser(username = "admin", roles = {"ADMIN"})
        void propose_approve_blocklist_and_revert_lifecycle() throws Exception {
            mockMvc.perform(post("/api/response-actions")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"actionType\":\"BLOCK_IP_SIM\",\"targetValue\":\"not-an-ip\",\"reason\":\"Brute force from attacker\"}")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());

            mockMvc.perform(post("/api/response-actions")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"actionType\":\"BLOCK_IP_SIM\",\"targetValue\":\"203.0.113.50\",\"reason\":\"Brute force from attacker\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("PROPOSED"))
                    .andExpect(jsonPath("$.simulation").value(true));

            Long id = responseActionRepository.findAll().get(0).getId();

            mockMvc.perform(post("/api/response-actions/" + id + "/approve")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"confirmSimulation\":false,\"note\":\"Approved\"}")
                            .with(csrf()))
                    .andExpect(status().isBadRequest());

            mockMvc.perform(post("/api/response-actions/" + id + "/approve")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"confirmSimulation\":true,\"note\":\"Approved simulation\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("EXECUTED_SIM"));

            mockMvc.perform(get("/api/response-actions/blocklist"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$", hasSize(1)));

            mockMvc.perform(post("/api/response-actions/" + id + "/revert")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"note\":\"False alarm\"}")
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("REVERTED"));

            mockMvc.perform(get("/api/response-actions/blocklist"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$", hasSize(0)));
        }

        @Test
        @WithMockUser(username = "user", roles = {"USER"})
        void user_cannot_approve_gets_403() throws Exception {
            mockMvc.perform(post("/api/response-actions/1/approve")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"confirmSimulation\":true,\"note\":\"Trying\"}")
                            .with(csrf()))
                    .andExpect(status().isForbidden());
        }
    }
}
