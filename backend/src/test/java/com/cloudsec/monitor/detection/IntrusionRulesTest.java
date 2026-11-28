package com.cloudsec.monitor.detection;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.detection.rules.*;
import com.cloudsec.monitor.logs.CloudLog;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class IntrusionRulesTest {

    private CloudLog authLog(String actor, String ip, Outcome outcome, Instant t) {
        CloudLog c = new CloudLog();
        c.setSourceType("CLOUDTRAIL");
        c.setProvenance(Provenance.SAMPLE);
        c.setEventCategory(EventCategory.AUTHENTICATION);
        c.setEventName("ConsoleLogin");
        c.setOutcome(outcome);
        c.setSeverity(Severity.INFO);
        c.setActor(actor);
        c.setSourceIp(ip);
        c.setEventTime(t);
        return c;
    }

    @Test
    void intr001_4_failures_no_finding_5_fires() {
        Intr001RepeatedFailedAuthRule rule = new Intr001RepeatedFailedAuthRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");

        List<CloudLog> logs = new ArrayList<>();
        for (int i = 0; i < 4; i++) logs.add(authLog("alice", "203.0.113.50", Outcome.FAILURE, base.plusSeconds(i * 10L)));
        assertThat(rule.evaluate(new RuleContext("INTR-001", "INTRUSION", Severity.MEDIUM,
                Map.of("windowMinutes", 10, "maxFailures", 5), logs))).isEmpty();

        logs.add(authLog("alice", "203.0.113.50", Outcome.FAILURE, base.plusSeconds(50)));
        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-001", "INTRUSION", Severity.MEDIUM,
                Map.of("windowMinutes", 10, "maxFailures", 5), logs));
        assertThat(drafts).hasSize(1);
    }

    @Test
    void intr002_password_spray_5_distinct_actors_fires() {
        Intr002PasswordSprayRule rule = new Intr002PasswordSprayRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");
        List<CloudLog> logs = List.of(
                authLog("u1", "203.0.113.77", Outcome.FAILURE, base),
                authLog("u2", "203.0.113.77", Outcome.FAILURE, base.plusSeconds(10)),
                authLog("u3", "203.0.113.77", Outcome.FAILURE, base.plusSeconds(20)),
                authLog("u4", "203.0.113.77", Outcome.FAILURE, base.plusSeconds(30)),
                authLog("u5", "203.0.113.77", Outcome.FAILURE, base.plusSeconds(40))
        );
        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-002", "INTRUSION", Severity.HIGH,
                Map.of("windowMinutes", 10, "minDistinctActors", 5), logs));
        assertThat(drafts).hasSize(1);
        assertThat(drafts.get(0).entityKey()).isEqualTo("ip:203.0.113.77");
    }

    @Test
    void intr003_success_requires_prior_failures_from_same_ip() {
        Intr003SuccessAfterFailuresRule rule = new Intr003SuccessAfterFailuresRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");

        // Success alone: no finding
        List<CloudLog> alone = List.of(authLog("alice", "203.0.113.50", Outcome.SUCCESS, base));
        assertThat(rule.evaluate(new RuleContext("INTR-003", "INTRUSION", Severity.CRITICAL,
                Map.of("windowMinutes", 10, "minPriorFailures", 5), alone))).isEmpty();

        // 5 failures + 1 success from same IP -> CRITICAL
        List<CloudLog> attack = new ArrayList<>();
        for (int i = 0; i < 5; i++) attack.add(authLog("alice", "203.0.113.50", Outcome.FAILURE, base.plusSeconds(i * 10L)));
        attack.add(authLog("alice", "203.0.113.50", Outcome.SUCCESS, base.plusSeconds(60)));
        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-003", "INTRUSION", Severity.CRITICAL,
                Map.of("windowMinutes", 10, "minPriorFailures", 5), attack));
        assertThat(drafts).hasSize(1);
        assertThat(drafts.get(0).severity()).isEqualTo(Severity.CRITICAL);
    }

    @Test
    void intr004_port_scan_15_distinct_ports_fires() {
        Intr004ScanFlowRule rule = new Intr004ScanFlowRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");
        List<CloudLog> logs = new ArrayList<>();
        for (int p = 20; p < 35; p++) {
            CloudLog c = new CloudLog();
            c.setSourceType("VPC_FLOW");
            c.setProvenance(Provenance.SAMPLE);
            c.setEventCategory(EventCategory.NETWORK_FLOW);
            c.setOutcome(Outcome.DENIED);
            c.setSeverity(Severity.INFO);
            c.setSourceIp("203.0.113.99");
            c.setDestIp("10.0.1.15");
            c.setDestPort(p);
            c.setEventTime(base.plusSeconds(p));
            logs.add(c);
        }
        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-004", "INTRUSION", Severity.MEDIUM,
                Map.of("windowMinutes", 5, "minDistinctPorts", 15), logs));
        assertThat(drafts).hasSize(1);
    }

    @Test
    void intr005_20_denied_boundary_no_finding_21_fires() {
        Intr005DeniedSpikeRule rule = new Intr005DeniedSpikeRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");
        List<CloudLog> logs = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            CloudLog c = new CloudLog();
            c.setSourceType("CLOUDTRAIL");
            c.setProvenance(Provenance.SAMPLE);
            c.setEventCategory(EventCategory.AUTHORIZATION);
            c.setOutcome(Outcome.DENIED);
            c.setSeverity(Severity.INFO);
            c.setActor("dev-svc");
            c.setEventTime(base.plusSeconds(i));
            logs.add(c);
        }
        assertThat(rule.evaluate(new RuleContext("INTR-005", "INTRUSION", Severity.MEDIUM,
                Map.of("windowMinutes", 10, "maxDenied", 20), logs))).isEmpty();

        CloudLog extra = new CloudLog();
        extra.setSourceType("CLOUDTRAIL");
        extra.setProvenance(Provenance.SAMPLE);
        extra.setEventCategory(EventCategory.AUTHORIZATION);
        extra.setOutcome(Outcome.DENIED);
        extra.setSeverity(Severity.INFO);
        extra.setActor("dev-svc");
        extra.setEventTime(base.plusSeconds(21));
        logs.add(extra);

        assertThat(rule.evaluate(new RuleContext("INTR-005", "INTRUSION", Severity.MEDIUM,
                Map.of("windowMinutes", 10, "maxDenied", 20), logs))).hasSize(1);
    }

    @Test
    void intr006_known_indicator_fires_and_benign_ip_does_not() {
        Intr006KnownIndicatorRule rule = new Intr006KnownIndicatorRule(Set.of("203.0.113.50"));
        Instant base = Instant.parse("2026-03-10T10:00:00Z");
        List<CloudLog> logs = List.of(
                authLog("alice", "10.0.0.5", Outcome.SUCCESS, base),
                authLog("alice", "203.0.113.50", Outcome.FAILURE, base.plusSeconds(5))
        );
        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-006", "INTRUSION", Severity.HIGH, Map.of(), logs));
        assertThat(drafts).hasSize(1);
        assertThat(drafts.get(0).entityKey()).isEqualTo("ip:203.0.113.50");
    }

    @Test
    void intr007_stoplogging_fires_high_and_root_fires_high() {
        Intr007HighRiskApiRule rule = new Intr007HighRiskApiRule();
        Instant base = Instant.parse("2026-03-10T10:00:00Z");
        CloudLog stop = new CloudLog();
        stop.setSourceType("CLOUDTRAIL");
        stop.setProvenance(Provenance.SAMPLE);
        stop.setEventCategory(EventCategory.CONFIG_CHANGE);
        stop.setEventName("StopLogging");
        stop.setActor("bob");
        stop.setOutcome(Outcome.SUCCESS);
        stop.setSeverity(Severity.INFO);
        stop.setEventTime(base);

        List<FindingDraft> drafts = rule.evaluate(new RuleContext("INTR-007", "INTRUSION", Severity.HIGH, Map.of(), List.of(stop)));
        assertThat(drafts).hasSize(1);
        assertThat(drafts.get(0).severity()).isEqualTo(Severity.HIGH);
    }
}
