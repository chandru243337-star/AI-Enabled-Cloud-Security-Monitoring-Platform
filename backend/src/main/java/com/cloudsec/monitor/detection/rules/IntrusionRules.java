package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.*;
import com.cloudsec.monitor.logs.CloudLog;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.*;

public final class IntrusionRules {
    private IntrusionRules() {}

    @Component
    public static class Intr001RepeatedFailedAuthRule implements DetectionRuleEvaluator {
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

    @Component
    public static class Intr002PasswordSprayRule implements DetectionRuleEvaluator {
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

    @Component
    public static class Intr003SuccessAfterFailuresRule implements DetectionRuleEvaluator {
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

    @Component
    public static class Intr004ScanFlowRule implements DetectionRuleEvaluator {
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
                        } else if (left <= activeEnd) {
                            activeEnd = right;
                        } else {
                            List<CloudLog> slice = events.subList(activeStart, activeEnd + 1);
                            Set<Integer> slicePorts = new HashSet<>();
                            for (CloudLog sl : slice) slicePorts.add(sl.getDestPort());
                            drafts.add(buildDraft(ctx, srcIp, dstIp, slice, slicePorts.size(), minDistinctPorts, windowMinutes));
                            activeStart = left;
                            activeEnd = right;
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

    @Component
    public static class Intr005DeniedSpikeRule implements DetectionRuleEvaluator {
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
                    Severity sev = WindowUtils.escalateIfThreeX(ctx.getBaseSeverity(), observed, threshold);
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

    @Component
    public static class Intr006KnownIndicatorRule implements DetectionRuleEvaluator {
        private static final Set<String> FALLBACK_INDICATORS =
                Set.of("203.0.113.50", "203.0.113.77", "203.0.113.99", "198.51.100.200", "192.0.2.99");

        private final Set<String> indicators;
        private final boolean customIndicators;

        public Intr006KnownIndicatorRule() {
            this.indicators = loadIndicators();
            this.customIndicators = false;
        }

        public Intr006KnownIndicatorRule(Set<String> indicators) {
            this.indicators = indicators != null ? indicators : Set.of();
            this.customIndicators = true;
        }

        private static Set<String> loadIndicators() {
            try (InputStream is = new ClassPathResource("seed/detection-rule-defaults.json").getInputStream()) {
                ObjectMapper mapper = new ObjectMapper();
                JsonNode rules = mapper.readTree(is);
                for (JsonNode rule : rules) {
                    if ("INTR-006".equals(rule.path("ruleId").asText())) {
                        JsonNode params = mapper.readTree(rule.path("paramsJson").asText("{}"));
                        JsonNode arr = params.path("indicators");
                        if (arr.isArray() && !arr.isEmpty()) {
                            Set<String> loaded = new LinkedHashSet<>();
                            arr.forEach(n -> loaded.add(n.asText()));
                            return loaded;
                        }
                    }
                }
            } catch (Exception e) {
                LoggerFactory.getLogger(Intr006KnownIndicatorRule.class)
                        .warn("Failed to load INTR-006 indicators from detection-rule-defaults.json, using defaults", e);
            }
            return FALLBACK_INDICATORS;
        }

        @Override
        public String ruleId() {
            return "INTR-006";
        }

        @Override
        public List<FindingDraft> evaluate(RuleContext ctx) {
            Set<String> activeIndicators = this.indicators;
            if (!customIndicators && ctx.getParams().get("indicators") instanceof Collection<?> paramList && !paramList.isEmpty()) {
                Set<String> fromCtx = new LinkedHashSet<>();
                for (Object item : paramList) {
                    if (item != null) fromCtx.add(item.toString());
                }
                if (!fromCtx.isEmpty()) activeIndicators = fromCtx;
            }

            Map<String, List<CloudLog>> grouped = new LinkedHashMap<>();

            for (CloudLog log : ctx.getLogs()) {
                if (log.getSourceIp() != null && activeIndicators.contains(log.getSourceIp())) {
                    grouped.computeIfAbsent(log.getSourceIp(), k -> new ArrayList<>()).add(log);
                } else if (log.getDestIp() != null && activeIndicators.contains(log.getDestIp())) {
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

    @Component
    public static class Intr007HighRiskApiRule implements DetectionRuleEvaluator {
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
}
