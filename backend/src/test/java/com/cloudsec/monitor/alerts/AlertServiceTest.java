package com.cloudsec.monitor.alerts;

import com.cloudsec.monitor.common.AlertStatus;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.correlation.SecurityEvent;
import com.cloudsec.monitor.correlation.SecurityEventRepository;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class AlertServiceTest {

    @Autowired MockMvc mockMvc;
    @Autowired AlertService alertService;
    @Autowired AlertRepository alertRepository;
    @Autowired SecurityEventRepository eventRepository;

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

        // Escalate event severity -> updates existing alert, does not create second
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

        // Valid: NEW -> ACKNOWLEDGED
        mockMvc.perform(patch("/api/alerts/" + a.getId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACKNOWLEDGED\",\"comment\":\"Investigating\"}")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));

        // Invalid: ACKNOWLEDGED -> NEW -> 409 Conflict
        mockMvc.perform(patch("/api/alerts/" + a.getId() + "/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"NEW\"}")
                        .with(csrf()))
                .andExpect(status().isConflict());
    }
}
