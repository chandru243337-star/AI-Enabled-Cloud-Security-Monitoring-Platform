package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
public class Anom001VolumeBurstRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "ANOM-001";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 5);
        int maxEvents = ctx.intParam("maxEvents", 100);
        int threshold = maxEvents + 1;

        Map<String, List<CloudLog>> byActor = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if ("VPC_FLOW".equalsIgnoreCase(log.getSourceType())) continue;
            String actor = log.getActor();
            if (actor == null || actor.isBlank()) continue;
            byActor.computeIfAbsent(actor, k -> new ArrayList<>()).add(log);
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : byActor.entrySet()) {
            String actor = entry.getKey();
            List<WindowUtils.MergedWindow> windows = WindowUtils.findMergedCountWindows(
                    entry.getValue(), windowMinutes, threshold);
            for (WindowUtils.MergedWindow w : windows) {
                int observed = w.events().size();
                Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), observed, threshold);
                Set<String> ips = new LinkedHashSet<>();
                for (CloudLog c : w.events()) {
                    if (c.getSourceIp() != null && !c.getSourceIp().isBlank()) {
                        ips.add("ip:" + c.getSourceIp());
                    }
                }
                String related = String.join(",", ips);
                Provenance prov = w.events().get(0).getProvenance() != null
                        ? w.events().get(0).getProvenance() : Provenance.SAMPLE;

                String explanation = String.format(
                        "ANOM-001 fired: %d non-flow events for actor:%s within %d min window (threshold > %d).",
                        observed, actor, windowMinutes, maxEvents);

                drafts.add(new FindingDraft(
                        ruleId(),
                        ctx.getCategory(),
                        "Request volume burst for " + actor,
                        sev,
                        "PRINCIPAL",
                        "actor:" + actor,
                        related.isEmpty() ? null : related,
                        w.firstSeen(),
                        w.lastSeen(),
                        observed + " events",
                        ">" + maxEvents + " in " + windowMinutes + "m",
                        explanation,
                        "Review API activity for this principal, check for compromised credentials or runaway automation.",
                        prov,
                        WindowUtils.sampleIds(w.events(), 20),
                        null
                ));
            }
        }
        return drafts;
    }
}
