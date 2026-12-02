package com.cloudsec.monitor.persistence;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.auth.UserEntity;
import com.cloudsec.monitor.auth.UserRepository;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.correlation.SecurityEvent;
import com.cloudsec.monitor.correlation.SecurityEventRepository;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.incidents.Incident;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.logs.CloudLog;
import com.cloudsec.monitor.logs.CloudLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DataJpaTest
@ActiveProfiles("test")
class PersistenceRoundTripTest {

    @Autowired UserRepository userRepo;
    @Autowired CloudLogRepository cloudLogRepo;
    @Autowired FindingRepository findingRepo;
    @Autowired AlertRepository alertRepo;
    @Autowired IncidentRepository incidentRepo;
    @Autowired SecurityEventRepository secEventRepo;

    @Test
    void user_saveAndFind() {
        UserEntity u = new UserEntity();
        u.setUsername("testuser");
        u.setEmail("test@example.com");
        u.setPasswordHash("$2a$10$hash");
        u.setRole("USER");
        u.setCreatedAt(Instant.now());
        userRepo.save(u);

        assertThat(userRepo.findByUsername("testuser")).isPresent();
        assertThat(userRepo.findByEmail("test@example.com")).isPresent();
    }

    @Test
    void user_duplicateUsername_throwsConstraintViolation() {
        UserEntity u1 = new UserEntity();
        u1.setUsername("dupuser");
        u1.setEmail("first@example.com");
        u1.setPasswordHash("hash1");
        u1.setRole("USER");
        u1.setCreatedAt(Instant.now());
        userRepo.save(u1);

        UserEntity u2 = new UserEntity();
        u2.setUsername("dupuser");
        u2.setEmail("second@example.com");
        u2.setPasswordHash("hash2");
        u2.setRole("USER");
        u2.setCreatedAt(Instant.now());

        assertThatThrownBy(() -> userRepo.saveAndFlush(u2))
            .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void cloudLog_saveAndFind_withDedupeHash() {
        CloudLog log = buildCloudLog("hash-abc-001");
        cloudLogRepo.save(log);

        assertThat(cloudLogRepo.existsByDedupeHash("hash-abc-001")).isTrue();
    }

    @Test
    void cloudLog_duplicateDedupeHash_throwsConstraintViolation() {
        CloudLog log1 = buildCloudLog("dup-hash-001");
        cloudLogRepo.save(log1);

        CloudLog log2 = buildCloudLog("dup-hash-001");
        assertThatThrownBy(() -> cloudLogRepo.saveAndFlush(log2))
            .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void finding_saveAndFind_withDedupeKey() {
        Finding f = buildFinding("finding-dedupe-001");
        findingRepo.save(f);

        assertThat(findingRepo.findByDedupeKey("finding-dedupe-001")).isPresent();
    }

    @Test
    void finding_duplicateDedupeKey_throwsConstraintViolation() {
        Finding f1 = buildFinding("dup-finding-001");
        findingRepo.save(f1);

        Finding f2 = buildFinding("dup-finding-001");
        assertThatThrownBy(() -> findingRepo.saveAndFlush(f2))
            .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void alert_saveAndFind() {
        SecurityEvent se = buildSecurityEvent("se-dedupe-001");
        secEventRepo.save(se);

        Alert a = new Alert();
        a.setSecurityEventId(se.getId());
        a.setTitle("Test Alert");
        a.setSeverity(Severity.HIGH);
        a.setStatus(AlertStatus.NEW);
        a.setProvenance(Provenance.SAMPLE);
        a.setCreatedAt(Instant.now());
        a.setUpdatedAt(Instant.now());
        alertRepo.save(a);

        assertThat(alertRepo.findById(a.getId())).isPresent();
        assertThat(alertRepo.existsBySecurityEventId(se.getId())).isTrue();
    }

    @Test
    void incident_saveAndFind() {
        Incident inc = new Incident();
        inc.setTitle("Test Incident");
        inc.setSeverity(Severity.MEDIUM);
        inc.setCreatedBy("admin");
        inc.setCreatedAt(Instant.now());
        inc.setUpdatedAt(Instant.now());
        incidentRepo.save(inc);

        assertThat(incidentRepo.findById(inc.getId())).isPresent();
    }

    // ---- helpers ----

    private CloudLog buildCloudLog(String dedupeHash) {
        CloudLog log = new CloudLog();
        log.setSourceType("CLOUDTRAIL");
        log.setProvenance(Provenance.SAMPLE);
        log.setEventTime(Instant.now());
        log.setEventCategory(EventCategory.AUTHENTICATION);
        log.setEventName("ConsoleLogin");
        log.setActor("alice");
        log.setOutcome(Outcome.SUCCESS);
        log.setSeverity(Severity.INFO);
        log.setDedupeHash(dedupeHash);
        log.setIngestedAt(Instant.now());
        return log;
    }

    private Finding buildFinding(String dedupeKey) {
        Finding f = new Finding();
        f.setCategory("ANOMALY");
        f.setRuleId("ANOM-001");
        f.setTitle("Test Finding");
        f.setSeverity(Severity.MEDIUM);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        f.setProvenance(Provenance.SAMPLE);
        f.setDedupeKey(dedupeKey);
        f.setCreatedAt(Instant.now());
        f.setUpdatedAt(Instant.now());
        return f;
    }

    private SecurityEvent buildSecurityEvent(String dedupeKey) {
        SecurityEvent se = new SecurityEvent();
        se.setTitle("Test Event");
        se.setSeverity(Severity.HIGH);
        se.setEntityKey("ip:203.0.113.1");
        se.setWindowStart(Instant.now().minusSeconds(60));
        se.setWindowEnd(Instant.now());
        se.setFindingCount(1);
        se.setProvenance(Provenance.SAMPLE);
        se.setDedupeKey(dedupeKey);
        se.setCreatedAt(Instant.now());
        se.setUpdatedAt(Instant.now());
        return se;
    }

    @Nested
    class CloudLogRepositoryTests {

        private Instant base;

        @BeforeEach
        void setUp() {
            cloudLogRepo.deleteAll();
            base = Instant.parse("2026-03-10T10:00:00Z");
            cloudLogRepo.save(makeOrderedLog(1L, base.plus(10, ChronoUnit.MINUTES), "CLOUDTRAIL", "hash1"));
            cloudLogRepo.save(makeOrderedLog(1L, base.plus(2, ChronoUnit.MINUTES), "CLOUDTRAIL", "hash2"));
            cloudLogRepo.save(makeOrderedLog(2L, base.plus(5, ChronoUnit.MINUTES), "VPC_FLOW", "hash3"));
        }

        private CloudLog makeOrderedLog(Long uploadId, Instant eventTime, String sourceType, String hash) {
            CloudLog log = new CloudLog();
            log.setUploadId(uploadId);
            log.setEventTime(eventTime);
            log.setIngestedAt(Instant.now());
            log.setSourceType(sourceType);
            log.setProvenance(Provenance.SAMPLE);
            log.setEventCategory(EventCategory.AUTHENTICATION);
            log.setOutcome(Outcome.SUCCESS);
            log.setSeverity(Severity.INFO);
            log.setDedupeHash(hash);
            return log;
        }

        @Test
        void findAllOrderedByEventTime_returnsAscendingOrder() {
            Page<CloudLog> page = cloudLogRepo.findAllOrderedByEventTime(PageRequest.of(0, 10));
            assertThat(page.getTotalElements()).isEqualTo(3);
            assertThat(page.getContent().get(0).getDedupeHash()).isEqualTo("hash2");
            assertThat(page.getContent().get(1).getDedupeHash()).isEqualTo("hash3");
            assertThat(page.getContent().get(2).getDedupeHash()).isEqualTo("hash1");
        }

        @Test
        void findByUploadIdOrderedByEventTime_filtersByUploadAndOrders() {
            Page<CloudLog> page = cloudLogRepo.findByUploadIdOrderedByEventTime(1L, PageRequest.of(0, 10));
            assertThat(page.getTotalElements()).isEqualTo(2);
            assertThat(page.getContent().get(0).getDedupeHash()).isEqualTo("hash2");
            assertThat(page.getContent().get(1).getDedupeHash()).isEqualTo("hash1");
        }

        @Test
        void findByTimeRangeOrderedByEventTime_filtersRange() {
            Page<CloudLog> page = cloudLogRepo.findByTimeRangeOrderedByEventTime(
                    base.plus(4, ChronoUnit.MINUTES),
                    base.plus(11, ChronoUnit.MINUTES),
                    PageRequest.of(0, 10));
            assertThat(page.getTotalElements()).isEqualTo(2);
            assertThat(page.getContent().get(0).getDedupeHash()).isEqualTo("hash3");
            assertThat(page.getContent().get(1).getDedupeHash()).isEqualTo("hash1");
        }
    }
}
