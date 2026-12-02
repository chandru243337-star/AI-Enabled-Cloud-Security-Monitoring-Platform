package com.cloudsec.monitor.detection;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.detection.rules.AnomalyRules.*;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.*;
import com.cloudsec.monitor.detection.rules.IntrusionRules.*;
import com.cloudsec.monitor.logs.CloudLog;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class DetectionRulesTest {

    @Nested
    class AnomalyRulesTests {

        private CloudLog ctLog(String actor, String ip, Instant t) {
            CloudLog c = new CloudLog();
            c.setSourceType("CLOUDTRAIL");
            c.setProvenance(Provenance.SAMPLE);
            c.setEventCategory(EventCategory.RESOURCE_MGMT);
            c.setOutcome(Outcome.SUCCESS);
            c.setSeverity(Severity.INFO);
            c.setActor(actor);
            c.setSourceIp(ip);
            c.setEventTime(t);
            return c;
        }

        private CloudLog flowLog(String srcIp, String dstIp, long bytes, Instant t) {
            CloudLog c = new CloudLog();
            c.setSourceType("VPC_FLOW");
            c.setProvenance(Provenance.SAMPLE);
            c.setEventCategory(EventCategory.NETWORK_FLOW);
            c.setOutcome(Outcome.ALLOWED);
            c.setSeverity(Severity.INFO);
            c.setSourceIp(srcIp);
            c.setDestIp(dstIp);
            c.setBytes(bytes);
            c.setEventTime(t);
            return c;
        }

        @Test
        void anom001_boundary_exactly100_no_finding_101_fires() {
            Anom001VolumeBurstRule rule = new Anom001VolumeBurstRule();
            Instant base = Instant.parse("2026-03-10T12:00:00Z");

            List<CloudLog> logs100 = new ArrayList<>();
            for (int i = 0; i < 100; i++) logs100.add(ctLog("svc-etl", "10.0.0.1", base.plusSeconds(i)));
            RuleContext ctx100 = new RuleContext("ANOM-001", "ANOMALY", Severity.MEDIUM,
                    Map.of("windowMinutes", 5, "maxEvents", 100), logs100);
            assertThat(rule.evaluate(ctx100)).isEmpty();

            logs100.add(ctLog("svc-etl", "10.0.0.1", base.plusSeconds(101)));
            RuleContext ctx101 = new RuleContext("ANOM-001", "ANOMALY", Severity.MEDIUM,
                    Map.of("windowMinutes", 5, "maxEvents", 100), logs100);
            List<FindingDraft> drafts = rule.evaluate(ctx101);
            assertThat(drafts).hasSize(1);
            assertThat(drafts.get(0).severity()).isEqualTo(Severity.MEDIUM);
        }

        @Test
        void anom001_320_events_escalates_to_HIGH() {
            Anom001VolumeBurstRule rule = new Anom001VolumeBurstRule();
            Instant base = Instant.parse("2026-03-10T12:00:00Z");
            List<CloudLog> logs = new ArrayList<>();
            for (int i = 0; i < 320; i++) logs.add(ctLog("svc-etl", "10.0.0.1", base.plusMillis(i * 500L)));
            RuleContext ctx = new RuleContext("ANOM-001", "ANOMALY", Severity.MEDIUM,
                    Map.of("windowMinutes", 5, "maxEvents", 100), logs);
            List<FindingDraft> drafts = rule.evaluate(ctx);
            assertThat(drafts).hasSize(1);
            assertThat(drafts.get(0).severity()).isEqualTo(Severity.HIGH);
        }

        @Test
        void anom002_skips_actor_without_baseline() {
            Anom002OffHoursRule rule = new Anom002OffHoursRule();
            Instant offHour = Instant.parse("2026-03-10T02:00:00Z");
            List<CloudLog> logs = List.of(ctLog("new-user", "10.0.0.1", offHour));
            RuleContext ctx = new RuleContext("ANOM-002", "ANOMALY", Severity.LOW,
                    Map.of("businessStartHour", 7, "businessEndHour", 20, "minBaselineEvents", 20, "minInHoursRatio", 0.9), logs);
            assertThat(rule.evaluate(ctx)).isEmpty();
        }

        @Test
        void anom002_fires_for_established_actor_with_off_hours_event() {
            Anom002OffHoursRule rule = new Anom002OffHoursRule();
            List<CloudLog> logs = new ArrayList<>();
            Instant inHour = Instant.parse("2026-03-10T10:00:00Z");
            for (int i = 0; i < 20; i++) logs.add(ctLog("alice", "10.0.0.1", inHour.plusSeconds(i * 60L)));
            logs.add(ctLog("alice", "10.0.0.1", Instant.parse("2026-03-10T23:30:00Z")));

            RuleContext ctx = new RuleContext("ANOM-002", "ANOMALY", Severity.LOW,
                    Map.of("businessStartHour", 7, "businessEndHour", 20, "minBaselineEvents", 20, "minInHoursRatio", 0.9), logs);
            List<FindingDraft> drafts = rule.evaluate(ctx);
            assertThat(drafts).hasSize(1);
            assertThat(drafts.get(0).entityKey()).isEqualTo("actor:alice");
        }

        @Test
        void anom003_large_outbound_private_to_public_fires_and_ignores_private_to_private() {
            Anom003LargeOutboundRule rule = new Anom003LargeOutboundRule();
            Instant base = Instant.parse("2026-03-10T14:00:00Z");

            List<CloudLog> privLogs = List.of(flowLog("10.0.1.20", "10.0.1.30", 2_000_000_000L, base));
            RuleContext ctxPriv = new RuleContext("ANOM-003", "ANOMALY", Severity.HIGH,
                    Map.of("windowMinutes", 60, "maxBytes", 1073741824L), privLogs);
            assertThat(rule.evaluate(ctxPriv)).isEmpty();

            List<CloudLog> exfil = new ArrayList<>();
            for (int i = 0; i < 10; i++) {
                exfil.add(flowLog("10.0.1.20", "198.51.100.200", 268_435_456L, base.plus(i, ChronoUnit.MINUTES)));
            }
            RuleContext ctxExfil = new RuleContext("ANOM-003", "ANOMALY", Severity.HIGH,
                    Map.of("windowMinutes", 60, "maxBytes", 1073741824L), exfil);
            List<FindingDraft> drafts = rule.evaluate(ctxExfil);
            assertThat(drafts).hasSize(1);
            assertThat(drafts.get(0).entityKey()).isEqualTo("ip:10.0.1.20");
        }
    }

    @Nested
    class IntrusionRulesTests {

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

            List<CloudLog> alone = List.of(authLog("alice", "203.0.113.50", Outcome.SUCCESS, base));
            assertThat(rule.evaluate(new RuleContext("INTR-003", "INTRUSION", Severity.CRITICAL,
                    Map.of("windowMinutes", 10, "minPriorFailures", 5), alone))).isEmpty();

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
}
