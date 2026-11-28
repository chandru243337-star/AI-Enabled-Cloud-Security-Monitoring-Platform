package com.cloudsec.monitor.detection;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.detection.rules.*;
import com.cloudsec.monitor.logs.CloudLog;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AnomalyRulesTest {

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

        // Private to private: ignored even if > 1 GiB
        List<CloudLog> privLogs = List.of(flowLog("10.0.1.20", "10.0.1.30", 2_000_000_000L, base));
        RuleContext ctxPriv = new RuleContext("ANOM-003", "ANOMALY", Severity.HIGH,
                Map.of("windowMinutes", 60, "maxBytes", 1073741824L), privLogs);
        assertThat(rule.evaluate(ctxPriv)).isEmpty();

        // Private to public: 2.5 GiB -> fires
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
