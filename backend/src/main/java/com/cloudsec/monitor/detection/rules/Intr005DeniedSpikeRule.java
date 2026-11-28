package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
public class Intr005DeniedSpikeRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "INTR-005";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 10);
        int maxDenied = ctx.intParam("maxDenied", 20);
        int threshold = maxDenied + 1;

        Map<String, List<CloudLog>> byActor = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if (log.getEventCategory() != EventCategory.AUTHORIZATION) continue;
            if (log.getOutcome() != Outcome.DENIED) continue;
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
                Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), observed, maxDenied);
                Set<String> ips = new LinkedHashSet<>();
                for (CloudLog c : w.events()) {
                    if (c.getSourceIp() != null && !c.getSourceIp().isBlank()) ips.add("ip:" + c.getSourceIp());
                }
                Provenance prov = w.events().get(0).getProvenance() != null
                        ? w.events().get(0).getProvenance() : Provenance.SAMPLE;

                String explanation = String.format(
                        "INTR-005 fired: %d DENIED authorization events for actor:%s within %d min (threshold > %d).",
                        observed, actor, windowMinutes, maxDenied);

                drafts.add(new FindingDraft(
                        ruleId(),
                        ctx.getCategory(),
                        "Denied-access spike for " + actor,
                        sev,
                        "PRINCIPAL",
                        "actor:" + actor,
                        ips.isEmpty() ? null : String.join(",", ips),
                        w.firstSeen(),
                        w.lastSeen(),
                        observed + " denied events",
                        ">" + maxDenied + " in " + windowMinutes + "m",
                        explanation,
                        "Review IAM permissions for " + actor + " and check for unauthorized enumeration.",
                        prov,
                        WindowUtils.sampleIds(w.events(), 20),
                        null
                ));
            }
        }
        return drafts;
    }
}
