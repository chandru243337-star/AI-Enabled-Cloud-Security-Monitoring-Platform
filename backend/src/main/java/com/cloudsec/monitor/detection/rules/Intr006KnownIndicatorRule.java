package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.logs.CloudLog;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

@Component
public class Intr006KnownIndicatorRule implements DetectionRuleEvaluator {

    private final Set<String> indicators;

    public Intr006KnownIndicatorRule() {
        this.indicators = loadIndicators();
    }

    public Intr006KnownIndicatorRule(Set<String> indicators) {
        this.indicators = indicators != null ? indicators : Set.of();
    }

    private static Set<String> loadIndicators() {
        try (InputStream is = new ClassPathResource("seed/known_test_indicators.json").getInputStream()) {
            List<String> list = new ObjectMapper().readValue(is, new TypeReference<>() {});
            return new HashSet<>(list);
        } catch (Exception e) {
            LoggerFactory.getLogger(Intr006KnownIndicatorRule.class)
                    .warn("Failed to load known_test_indicators.json, using hardcoded defaults", e);
            return Set.of("203.0.113.50", "203.0.113.77", "203.0.113.99", "198.51.100.200", "192.0.2.99");
        }
    }

    @Override
    public String ruleId() {
        return "INTR-006";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        // Group by indicatorIp only
        Map<String, List<CloudLog>> grouped = new LinkedHashMap<>();

        for (CloudLog log : ctx.getLogs()) {
            if (log.getSourceIp() != null && indicators.contains(log.getSourceIp())) {
                grouped.computeIfAbsent(log.getSourceIp(), k -> new ArrayList<>()).add(log);
            } else if (log.getDestIp() != null && indicators.contains(log.getDestIp())) {
                grouped.computeIfAbsent(log.getDestIp(), k -> new ArrayList<>()).add(log);
            }
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : grouped.entrySet()) {
            String ip = entry.getKey();
            List<CloudLog> events = entry.getValue();
            events.sort(Comparator.comparing(CloudLog::getEventTime));
            Set<String> related = new LinkedHashSet<>();
            for (CloudLog c : events) {
                if (c.getActor() != null && !c.getActor().isBlank()) related.add("actor:" + c.getActor());
                if (c.getSourceIp() != null && !c.getSourceIp().equals(ip)) related.add("ip:" + c.getSourceIp());
                if (c.getDestIp() != null && !c.getDestIp().equals(ip)) related.add("ip:" + c.getDestIp());
            }
            Provenance prov = events.get(0).getProvenance() != null ? events.get(0).getProvenance() : Provenance.SAMPLE;
            String explanation = String.format(
                    "INTR-006 fired: %d events matched known test indicator ip:%s.",
                    events.size(), ip);

            drafts.add(new FindingDraft(
                    ruleId(),
                    ctx.getCategory(),
                    "Known test indicator activity: " + ip,
                    ctx.getBaseSeverity(),
                    "IP",
                    "ip:" + ip,
                    related.isEmpty() ? null : String.join(",", related),
                    events.get(0).getEventTime(),
                    events.get(events.size() - 1).getEventTime(),
                    events.size() + " matching events",
                    "Indicator watchlist match",
                    explanation,
                    "Investigate all communications with " + ip + " and consider a simulated block in Response.",
                    prov,
                    WindowUtils.sampleIds(events, 20),
                    null
            ));
        }
        return drafts;
    }
}
