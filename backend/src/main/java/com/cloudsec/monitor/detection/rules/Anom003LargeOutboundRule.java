package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.IpUtils;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Component
public class Anom003LargeOutboundRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "ANOM-003";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 60);
        long maxBytes = ctx.longParam("maxBytes", 1073741824L);
        Duration win = Duration.ofMinutes(windowMinutes);

        Map<String, List<CloudLog>> bySourceIp = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if (!"VPC_FLOW".equalsIgnoreCase(log.getSourceType())) continue;
            if (log.getBytes() == null || log.getBytes() <= 0) continue;
            String src = log.getSourceIp();
            String dst = log.getDestIp();
            if (src == null || dst == null) continue;
            if (IpUtils.isPrivate(src) && !IpUtils.isPrivate(dst)) {
                bySourceIp.computeIfAbsent(src, k -> new ArrayList<>()).add(log);
            }
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : bySourceIp.entrySet()) {
            String srcIp = entry.getKey();
            List<CloudLog> events = entry.getValue();
            events.sort(Comparator.comparing(CloudLog::getEventTime));

            int left = 0;
            long runningBytes = 0;
            int activeStart = -1;
            int activeEnd = -1;

            for (int right = 0; right < events.size(); right++) {
                runningBytes += events.get(right).getBytes();
                Instant rTime = events.get(right).getEventTime();
                while (left <= right && Duration.between(events.get(left).getEventTime(), rTime).compareTo(win) > 0) {
                    runningBytes -= events.get(left).getBytes();
                    left++;
                }
                if (runningBytes >= maxBytes) {
                    if (activeStart == -1) {
                        activeStart = left;
                        activeEnd = right;
                    } else if (events.get(left).getEventTime().isBefore(events.get(activeEnd).getEventTime())
                            || events.get(left).getEventTime().equals(events.get(activeEnd).getEventTime())) {
                        activeEnd = Math.max(activeEnd, right);
                    } else {
                        List<CloudLog> slice = events.subList(activeStart, activeEnd + 1);
                        long observedBytes = 0;
                        for (CloudLog sl : slice) observedBytes += sl.getBytes();
                        drafts.add(buildDraft(ctx, srcIp, slice, observedBytes, maxBytes, windowMinutes));
                        activeStart = left;
                        activeEnd = right;
                    }
                }
            }
            if (activeStart != -1) {
                List<CloudLog> slice = events.subList(activeStart, activeEnd + 1);
                long observedBytes = 0;
                for (CloudLog sl : slice) observedBytes += sl.getBytes();
                drafts.add(buildDraft(ctx, srcIp, slice, observedBytes, maxBytes, windowMinutes));
            }
        }
        return drafts;
    }

    private FindingDraft buildDraft(RuleContext ctx, String srcIp, List<CloudLog> slice,
                                    long observedBytes, long maxBytes, int windowMinutes) {
        Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), observedBytes, maxBytes);
        Set<String> dests = new LinkedHashSet<>();
        for (CloudLog c : slice) {
            if (c.getDestIp() != null) dests.add("ip:" + c.getDestIp());
        }
        Provenance prov = slice.get(0).getProvenance() != null ? slice.get(0).getProvenance() : Provenance.SAMPLE;
        String explanation = String.format(
                "ANOM-003 fired: %d bytes outbound from ip:%s within %d min window (threshold %d bytes).",
                observedBytes, srcIp, windowMinutes, maxBytes);

        return new FindingDraft(
                ruleId(),
                ctx.getCategory(),
                "Large outbound transfer from " + srcIp,
                sev,
                "IP",
                "ip:" + srcIp,
                String.join(",", dests),
                slice.get(0).getEventTime(),
                slice.get(slice.size() - 1).getEventTime(),
                observedBytes + " bytes",
                maxBytes + " bytes in " + windowMinutes + "m",
                explanation,
                "Investigate outbound data transfer, verify destination IPs, and check for data exfiltration.",
                prov,
                WindowUtils.sampleIds(slice, 20),
                null
        );
    }
}
