package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

@Component
public class Intr007HighRiskApiRule implements DetectionRuleEvaluator {

    private static final Map<String, Severity> DEFAULT_WATCHLIST = Map.ofEntries(
            Map.entry("StopLogging", Severity.HIGH),
            Map.entry("DeleteTrail", Severity.HIGH),
            Map.entry("DeleteFlowLogs", Severity.HIGH),
            Map.entry("DeleteDetector", Severity.HIGH),
            Map.entry("DeletePublicAccessBlock", Severity.HIGH),
            Map.entry("AuthorizeSecurityGroupIngress", Severity.MEDIUM),
            Map.entry("CreateAccessKey", Severity.MEDIUM),
            Map.entry("AttachUserPolicy", Severity.MEDIUM),
            Map.entry("PutUserPolicy", Severity.MEDIUM),
            Map.entry("CreateLoginProfile", Severity.MEDIUM)
    );

    @Override
    public String ruleId() {
        return "INTR-007";
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<FindingDraft> evaluate(RuleContext ctx) {
        Map<String, Severity> watchlist = new HashMap<>(DEFAULT_WATCHLIST);
        Object wlObj = ctx.getParams().get("watchlist");
        if (wlObj instanceof Map<?, ?> map) {
            watchlist.clear();
            for (Map.Entry<?, ?> e : map.entrySet()) {
                try {
                    watchlist.put(e.getKey().toString(), Severity.valueOf(e.getValue().toString().toUpperCase()));
                } catch (IllegalArgumentException ignored) {}
            }
        }
        Severity rootSev = Severity.HIGH;
        try {
            rootSev = Severity.valueOf(ctx.stringParam("rootUsageSeverity", "HIGH").toUpperCase());
        } catch (IllegalArgumentException ignored) {}

        // Group by (actor, eventName, UTC day)
        Map<String, List<CloudLog>> grouped = new LinkedHashMap<>();
        Map<String, Severity> sevMap = new HashMap<>();

        for (CloudLog log : ctx.getLogs()) {
            if ("VPC_FLOW".equalsIgnoreCase(log.getSourceType())) continue;
            String actor = log.getActor() != null ? log.getActor() : "unknown";
            String eventName = log.getEventName() != null ? log.getEventName() : "";
            LocalDate day = log.getEventTime().atZone(ZoneOffset.UTC).toLocalDate();

            boolean isRoot = "root".equalsIgnoreCase(actor);
            Severity watchSev = watchlist.get(eventName);

            if (watchSev != null || isRoot) {
                Severity effective = watchSev != null ? watchSev : rootSev;
                if (isRoot && watchSev != null && rootSev.ordinal() > watchSev.ordinal()) {
                    effective = rootSev;
                }
                String key = actor + "|" + eventName + "|" + day;
                grouped.computeIfAbsent(key, k -> new ArrayList<>()).add(log);
                sevMap.put(key, effective);
            }
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : grouped.entrySet()) {
            String key = entry.getKey();
            String[] parts = key.split("\\|", 3);
            String actor = parts[0];
            String eventName = parts[1];
            List<CloudLog> events = entry.getValue();
            Severity sev = sevMap.get(key);

            Set<String> related = new LinkedHashSet<>();
            for (CloudLog c : events) {
                if (c.getSourceIp() != null && !c.getSourceIp().isBlank()) related.add("ip:" + c.getSourceIp());
                if (c.getResource() != null && !c.getResource().isBlank()) related.add("res:" + c.getResource());
            }
            Provenance prov = events.get(0).getProvenance() != null ? events.get(0).getProvenance() : Provenance.SAMPLE;
            String explanation = String.format(
                    "INTR-007 fired: high-risk API '%s' invoked %d time(s) by actor:%s.",
                    eventName, events.size(), actor);

            drafts.add(new FindingDraft(
                    ruleId(),
                    ctx.getCategory(),
                    "High-risk API call: " + eventName + " by " + actor,
                    sev,
                    "PRINCIPAL",
                    "actor:" + actor,
                    related.isEmpty() ? null : String.join(",", related),
                    events.get(0).getEventTime(),
                    events.get(events.size() - 1).getEventTime(),
                    eventName + " (" + events.size() + "x)",
                    "Watchlist / root-usage policy",
                    explanation,
                    "Verify change authorization for " + eventName + " and restore logging/security controls if unauthorized.",
                    prov,
                    WindowUtils.sampleIds(events, 20),
                    null
            ));
        }
        return drafts;
    }
}
