package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
public class Intr001RepeatedFailedAuthRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "INTR-001";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 10);
        int maxFailures = ctx.intParam("maxFailures", 5);

        Map<String, List<CloudLog>> byIp = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if (log.getEventCategory() != EventCategory.AUTHENTICATION) continue;
            if (log.getOutcome() != Outcome.FAILURE) continue;
            String ip = log.getSourceIp();
            if (ip == null || ip.isBlank()) continue;
            byIp.computeIfAbsent(ip, k -> new ArrayList<>()).add(log);
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : byIp.entrySet()) {
            String ip = entry.getKey();
            List<WindowUtils.MergedWindow> windows = WindowUtils.findMergedCountWindows(
                    entry.getValue(), windowMinutes, maxFailures);
            for (WindowUtils.MergedWindow w : windows) {
                int observed = w.events().size();
                Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), observed, maxFailures);
                Set<String> actors = new LinkedHashSet<>();
                for (CloudLog c : w.events()) {
                    if (c.getActor() != null && !c.getActor().isBlank()) actors.add("actor:" + c.getActor());
                }
                Provenance prov = w.events().get(0).getProvenance() != null
                        ? w.events().get(0).getProvenance() : Provenance.SAMPLE;

                String explanation = String.format(
                        "INTR-001 fired: %d failed authentication events from ip:%s within %d min (threshold %d in %d min).",
                        observed, ip, windowMinutes, maxFailures, windowMinutes);

                drafts.add(new FindingDraft(
                        ruleId(),
                        ctx.getCategory(),
                        "Repeated failed authentication from " + ip,
                        sev,
                        "IP",
                        "ip:" + ip,
                        actors.isEmpty() ? null : String.join(",", actors),
                        w.firstSeen(),
                        w.lastSeen(),
                        observed + " failures",
                        maxFailures + " in " + windowMinutes + "m",
                        explanation,
                        "Review targeted accounts, rotate credentials if needed, and consider a simulated IP block in Response.",
                        prov,
                        WindowUtils.sampleIds(w.events(), 20),
                        null
                ));
            }
        }
        return drafts;
    }
}
