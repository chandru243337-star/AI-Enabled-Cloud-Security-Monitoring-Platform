package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.EventCategory;
import com.cloudsec.monitor.common.Outcome;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Component
public class Intr003SuccessAfterFailuresRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "INTR-003";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 10);
        int minPriorFailures = ctx.intParam("minPriorFailures", 5);
        Duration win = Duration.ofMinutes(windowMinutes);

        Map<String, List<CloudLog>> failuresByIp = new HashMap<>();
        List<CloudLog> successes = new ArrayList<>();

        for (CloudLog log : ctx.getLogs()) {
            if (log.getEventCategory() != EventCategory.AUTHENTICATION) continue;
            String ip = log.getSourceIp();
            if (ip == null || ip.isBlank()) continue;
            if (log.getOutcome() == Outcome.FAILURE) {
                failuresByIp.computeIfAbsent(ip, k -> new ArrayList<>()).add(log);
            } else if (log.getOutcome() == Outcome.SUCCESS) {
                successes.add(log);
            }
        }

        // Pre-sort failures per IP
        for (List<CloudLog> fList : failuresByIp.values()) {
            fList.sort(Comparator.comparing(CloudLog::getEventTime));
        }

        List<FindingDraft> drafts = new ArrayList<>();
        Set<String> emittedPerIp = new HashSet<>();

        for (CloudLog succ : successes) {
            String ip = succ.getSourceIp();
            List<CloudLog> priorList = failuresByIp.get(ip);
            if (priorList == null || priorList.isEmpty()) continue;

            Instant sTime = succ.getEventTime();
            Instant minTime = sTime.minus(win);

            List<CloudLog> matchingFailures = new ArrayList<>();
            for (CloudLog f : priorList) {
                Instant fTime = f.getEventTime();
                if (!fTime.isBefore(minTime) && !fTime.isAfter(sTime)) {
                    matchingFailures.add(f);
                }
            }

            if (matchingFailures.size() >= minPriorFailures) {
                String firstFailureKey = matchingFailures.get(0).getId() != null
                        ? String.valueOf(matchingFailures.get(0).getId())
                        : String.valueOf(matchingFailures.get(0).getEventTime().toEpochMilli());
                String dedupeHint = ip + "|" + firstFailureKey;
                if (!emittedPerIp.add(dedupeHint)) continue;

                String actor = succ.getActor() != null ? succ.getActor() : "unknown";
                Provenance prov = succ.getProvenance() != null ? succ.getProvenance() : Provenance.SAMPLE;
                List<CloudLog> evidenceLogs = new ArrayList<>(matchingFailures);
                evidenceLogs.add(succ);

                String explanation = String.format(
                        "INTR-003 fired: successful authentication for actor:%s from ip:%s after %d failures within %d min (threshold %d).",
                        actor, ip, matchingFailures.size(), windowMinutes, minPriorFailures);

                drafts.add(new FindingDraft(
                        ruleId(),
                        ctx.getCategory(),
                        "Success after repeated failures from " + ip,
                        ctx.getBaseSeverity(),
                        "IP",
                        "ip:" + ip,
                        "actor:" + actor,
                        matchingFailures.get(0).getEventTime(),
                        sTime,
                        matchingFailures.size() + " prior failures + 1 success",
                        minPriorFailures + " prior failures in " + windowMinutes + "m",
                        explanation,
                        "Immediately rotate credentials for " + actor + ", revoke active sessions, and inspect activity.",
                        prov,
                        WindowUtils.sampleIds(evidenceLogs, 20),
                        null
                ));
            }
        }
        return drafts;
    }
}
