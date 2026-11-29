package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Component
public class Intr004ScanFlowRule implements DetectionRuleEvaluator {

    @Override
    public String ruleId() {
        return "INTR-004";
    }

    @Override
    public List<FindingDraft> evaluate(RuleContext ctx) {
        int windowMinutes = ctx.intParam("windowMinutes", 5);
        int minDistinctPorts = ctx.intParam("minDistinctPorts", 15);
        Duration win = Duration.ofMinutes(windowMinutes);

        Map<String, List<CloudLog>> bySrcDst = new LinkedHashMap<>();
        for (CloudLog log : ctx.getLogs()) {
            if (!"VPC_FLOW".equalsIgnoreCase(log.getSourceType())) continue;
            if (log.getSourceIp() == null || log.getDestIp() == null || log.getDestPort() == null) continue;
            String key = log.getSourceIp() + "|" + log.getDestIp();
            bySrcDst.computeIfAbsent(key, k -> new ArrayList<>()).add(log);
        }

        List<FindingDraft> drafts = new ArrayList<>();
        for (Map.Entry<String, List<CloudLog>> entry : bySrcDst.entrySet()) {
            String[] parts = entry.getKey().split("\\|", 2);
            String srcIp = parts[0];
            String dstIp = parts[1];
            List<CloudLog> events = entry.getValue();
            events.sort(Comparator.comparing(CloudLog::getEventTime));

            int left = 0;
            int activeStart = -1;
            int activeEnd = -1;
            int peakPorts = 0;

            for (int right = 0; right < events.size(); right++) {
                Instant rTime = events.get(right).getEventTime();
                while (left <= right && Duration.between(events.get(left).getEventTime(), rTime).compareTo(win) > 0) {
                    left++;
                }
                Set<Integer> ports = new HashSet<>();
                for (int i = left; i <= right; i++) {
                    ports.add(events.get(i).getDestPort());
                }
                if (ports.size() >= minDistinctPorts) {
                    if (activeStart == -1) {
                        activeStart = left;
                        activeEnd = right;
                        peakPorts = ports.size();
                    } else if (left <= activeEnd) {
                        activeEnd = right;
                        if (ports.size() > peakPorts) peakPorts = ports.size();
                    } else {
                        List<CloudLog> slice = events.subList(activeStart, activeEnd + 1);
                        Set<Integer> slicePorts = new HashSet<>();
                        for (CloudLog sl : slice) slicePorts.add(sl.getDestPort());
                        drafts.add(buildDraft(ctx, srcIp, dstIp, slice, slicePorts.size(), minDistinctPorts, windowMinutes));
                        activeStart = left;
                        activeEnd = right;
                        peakPorts = ports.size();
                    }
                }
            }
            if (activeStart != -1) {
                List<CloudLog> slice = events.subList(activeStart, activeEnd + 1);
                Set<Integer> slicePorts = new HashSet<>();
                for (CloudLog sl : slice) slicePorts.add(sl.getDestPort());
                drafts.add(buildDraft(ctx, srcIp, dstIp, slice, slicePorts.size(), minDistinctPorts, windowMinutes));
            }
        }
        return drafts;
    }

    private FindingDraft buildDraft(RuleContext ctx, String srcIp, String dstIp, List<CloudLog> slice,
                                    int distinctPorts, int minDistinctPorts, int windowMinutes) {
        Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), distinctPorts, minDistinctPorts);
        Provenance prov = slice.get(0).getProvenance() != null ? slice.get(0).getProvenance() : Provenance.SAMPLE;

        String explanation = String.format(
                "INTR-004 fired: ip:%s touched %d distinct destination ports on ip:%s within %d min (threshold %d).",
                srcIp, distinctPorts, dstIp, windowMinutes, minDistinctPorts);

        return new FindingDraft(
                ruleId(),
                ctx.getCategory(),
                "Port-scan flow pattern from " + srcIp + " to " + dstIp,
                sev,
                "IP",
                "ip:" + srcIp,
                "ip:" + dstIp,
                slice.get(0).getEventTime(),
                slice.get(slice.size() - 1).getEventTime(),
                distinctPorts + " distinct ports",
                minDistinctPorts + " ports in " + windowMinutes + "m",
                explanation,
                "Verify security group rules on " + dstIp + " and consider a simulated block for " + srcIp + ".",
                prov,
                WindowUtils.sampleIds(slice, 20),
                null
        );
    }
}
