package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.CommonUtils.IpUtils;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.*;
import com.cloudsec.monitor.logs.CloudLog;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

public final class AnomalyRules {
    private AnomalyRules() {}

    @Component
    public static class Anom001VolumeBurstRule implements DetectionRuleEvaluator {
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

    @Component
    public static class Anom002OffHoursRule implements DetectionRuleEvaluator {
        @Override
        public String ruleId() {
            return "ANOM-002";
        }

        @Override
        public List<FindingDraft> evaluate(RuleContext ctx) {
            int startHour = ctx.intParam("businessStartHour", 7);
            int endHour = ctx.intParam("businessEndHour", 20);
            int minBaseline = ctx.intParam("minBaselineEvents", 20);
            double minRatio = ctx.doubleParam("minInHoursRatio", 0.9);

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
                List<CloudLog> actorLogs = entry.getValue();
                if (actorLogs.size() < minBaseline) continue;

                int inHours = 0;
                List<CloudLog> offHours = new ArrayList<>();
                for (CloudLog c : actorLogs) {
                    int hour = c.getEventTime().atZone(ZoneOffset.UTC).getHour();
                    if (hour >= startHour && hour < endHour) {
                        inHours++;
                    } else {
                        offHours.add(c);
                    }
                }

                double ratio = (double) inHours / actorLogs.size();
                if (ratio < minRatio || offHours.isEmpty()) continue;

                Map<LocalDate, List<CloudLog>> byDay = new LinkedHashMap<>();
                for (CloudLog c : offHours) {
                    LocalDate day = c.getEventTime().atZone(ZoneOffset.UTC).toLocalDate();
                    byDay.computeIfAbsent(day, k -> new ArrayList<>()).add(c);
                }

                for (Map.Entry<LocalDate, List<CloudLog>> dayEntry : byDay.entrySet()) {
                    List<CloudLog> dayEvents = dayEntry.getValue();
                    Provenance prov = dayEvents.get(0).getProvenance() != null
                            ? dayEvents.get(0).getProvenance() : Provenance.SAMPLE;
                    String explanation = String.format(
                            "ANOM-002 fired: %d off-hours events for actor:%s on %s (baseline %.0f%% in-hours %02d:00-%02d:00 UTC).",
                            dayEvents.size(), actor, dayEntry.getKey(), ratio * 100.0, startHour, endHour);

                    drafts.add(new FindingDraft(
                            ruleId(),
                            ctx.getCategory(),
                            "Off-hours activity for " + actor,
                            ctx.getBaseSeverity(),
                            "PRINCIPAL",
                            "actor:" + actor,
                            null,
                            dayEvents.get(0).getEventTime(),
                            dayEvents.get(dayEvents.size() - 1).getEventTime(),
                            dayEvents.size() + " off-hours events",
                            String.format("Baseline >= %.0f%% in %02d:00-%02d:00 UTC", minRatio * 100, startHour, endHour),
                            explanation,
                            "Verify whether the off-hours activity was authorized.",
                            prov,
                            WindowUtils.sampleIds(dayEvents, 20),
                            null
                    ));
                }
            }
            return drafts;
        }
    }

    @Component
    public static class Anom003LargeOutboundRule implements DetectionRuleEvaluator {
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
}
