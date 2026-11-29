package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Component
public class Intr002PasswordSprayRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "INTR-002";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 10);
        int minDistinctActors = ctx.intParam("minDistinctActors", 5);
        Duration win = Duration.ofMinutes(windowMinutes);

        Map<String, List<CloudLog>> byIp = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if (log.getEventCategory() != EventCategory.AUTHENTICATION) continue;
            if (log.getOutcome() != Outcome.FAILURE) continue;
            if (log.getSourceIp() == null || log.getSourceIp().isBlank()) continue;
            if (log.getActor() == null || log.getActor().isBlank()) continue;
            byIp.computeIfAbsent(log.getSourceIp(), k -> new ArrayList<>()).add(log);
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : byIp.entrySet()) {
            String ip = entry.getKey();
            List<CloudLog> events = entry.getValue();
            events.sort(Comparator.comparing(CloudLog::getEventTime));

            int left = 0;
            int activeStart = -1;
            int activeEnd = -1;
            int peakDistinct = 0;
            Map<String, Integer> actorCounts = new HashMap<>();

            for (int right = 0; right < events.size(); right++) {
                CloudLog rLog = events.get(right);
                actorCounts.put(rLog.getActor(), actorCounts.getOrDefault(rLog.getActor(), 0) + 1);

                Instant rTime = rLog.getEventTime();
                while (left <= right && Duration.between(events.get(left).getEventTime(), rTime).compareTo(win) > 0) {
                    String leftActor = events.get(left).getActor();
                    int c = actorCounts.get(leftActor) - 1;
                    if (c <= 0) {
                        actorCounts.remove(leftActor);
                    } else {
                        actorCounts.put(leftActor, c);
                    }
                    left++;
                }

                int distinctCount = actorCounts.size();
                if (distinctCount >= minDistinctActors) {
                    if (activeStart == -1) {
                        activeStart = left;
                        activeEnd = right;
                        peakDistinct = distinctCount;
                    } else if (left <= activeEnd) {
                        activeEnd = right;
                        if (distinctCount > peakDistinct) peakDistinct = distinctCount;
                    } else {
                        drafts.add(buildDraft(ctx, ip, events.subList(activeStart, activeEnd + 1), peakDistinct, minDistinctActors, windowMinutes));
                        activeStart = left;
                        activeEnd = right;
                        peakDistinct = distinctCount;
                    }
                }
            }
            if (activeStart != -1) {
                drafts.add(buildDraft(ctx, ip, events.subList(activeStart, activeEnd + 1), peakDistinct, minDistinctActors, windowMinutes));
            }
        }
        return drafts;
    }

    private FindingDraft buildDraft(RuleContext ctx, String ip, List<CloudLog> slice,
                                    int distinctActors, int minDistinctActors, int windowMinutes) {
        Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), distinctActors, minDistinctActors);
        Set<String> actors = new LinkedHashSet<>();
        for (CloudLog c : slice) actors.add("actor:" + c.getActor());
        Provenance prov = slice.get(0).getProvenance() != null ? slice.get(0).getProvenance() : Provenance.SAMPLE;

        String explanation = String.format(
                "INTR-002 fired: failed authentication from ip:%s against %d distinct actors within %d min (threshold %d).",
                ip, distinctActors, windowMinutes, minDistinctActors);

        return new FindingDraft(
                ruleId(),
                ctx.getCategory(),
                "Password-spray pattern from " + ip,
                sev,
                "IP",
                "ip:" + ip,
                String.join(",", actors),
                slice.get(0).getEventTime(),
                slice.get(slice.size() - 1).getEventTime(),
                distinctActors + " distinct actors",
                minDistinctActors + " in " + windowMinutes + "m",
                explanation,
                "Enforce MFA, lock or review targeted accounts, and consider a simulated IP block in Response.",
                prov,
                WindowUtils.sampleIds(slice, 20),
                null
        );
    }
}
