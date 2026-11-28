package com.cloudsec.monitor.correlation;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class CorrelationServiceTest {

    @Autowired CorrelationService correlationService;
    @Autowired FindingRepository findingRepository;
    @Autowired SecurityEventRepository eventRepository;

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
        assertThat(events.get(0).getSeverity()).isEqualTo(Severity.CRITICAL); // HIGH + R2 (+1) = CRITICAL
        assertThat(events.get(0).getFindingCount()).isEqualTo(3);

        // Idempotent re-run
        correlationService.correlateDetectionFindings(30);
        assertThat(eventRepository.findAll()).hasSize(1);
    }

    @Test
    void findings_31_minutes_apart_are_not_merged() {
        Instant t = Instant.parse("2026-03-10T10:00:00Z");
        makeFinding("INTR-001", "INTRUSION", Severity.MEDIUM, "ip:203.0.113.50", null, t); // lastSeen = +2m
        makeFinding("INTR-006", "INTRUSION", Severity.HIGH, "ip:203.0.113.50", null, t.plus(35, ChronoUnit.MINUTES)); // 33m gap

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
        assertThat(events.get(0).getSeverity()).isEqualTo(Severity.HIGH); // MEDIUM + R3 (+1) = HIGH
    }

    @Test
    void severity_model_caps_at_critical() {
        SeverityModel.Result res = SeverityModel.calculate(Severity.CRITICAL, 4, true);
        assertThat(res.severity()).isEqualTo(Severity.CRITICAL);
    }
}
