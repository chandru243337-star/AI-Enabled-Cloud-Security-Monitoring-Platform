package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.logs.CloudLog;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public final class DetectionRuleSupport {
    private DetectionRuleSupport() {}

    public interface DetectionRuleEvaluator {
        String ruleId();
        List<FindingDraft> evaluate(RuleContext ctx);
    }

    public record FindingDraft(
            String ruleId,
            String category,
            String title,
            Severity severity,
            String entityType,
            String entityKey,
            String relatedKeys,
            Instant firstSeen,
            Instant lastSeen,
            String observedValue,
            String thresholdValue,
            String explanation,
            String recommendedAction,
            Provenance provenance,
            List<Long> sampleLogIds,
            String evidenceJson
    ) {}

    public static class RuleContext {
        private final String ruleId;
        private final String category;
        private final Severity baseSeverity;
        private final Map<String, Object> params;
        private final List<CloudLog> logs;

        public RuleContext(String ruleId, String category, Severity baseSeverity,
                           Map<String, Object> params, List<CloudLog> logs) {
            this.ruleId = ruleId;
            this.category = category;
            this.baseSeverity = baseSeverity;
            this.params = params != null ? params : Collections.emptyMap();
            this.logs = logs != null ? logs : Collections.emptyList();
        }

        public String getRuleId() { return ruleId; }
        public String getCategory() { return category; }
        public Severity getBaseSeverity() { return baseSeverity; }
        public Map<String, Object> getParams() { return params; }
        public List<CloudLog> getLogs() { return logs; }

        public int intParam(String key, int defaultVal) {
            Object v = params.get(key);
            if (v instanceof Number n) return n.intValue();
            if (v instanceof String s) {
                try { return Integer.parseInt(s); } catch (NumberFormatException ignored) {}
            }
            return defaultVal;
        }

        public long longParam(String key, long defaultVal) {
            Object v = params.get(key);
            if (v instanceof Number n) return n.longValue();
            if (v instanceof String s) {
                try { return Long.parseLong(s); } catch (NumberFormatException ignored) {}
            }
            return defaultVal;
        }

        public double doubleParam(String key, double defaultVal) {
            Object v = params.get(key);
            if (v instanceof Number n) return n.doubleValue();
            if (v instanceof String s) {
                try { return Double.parseDouble(s); } catch (NumberFormatException ignored) {}
            }
            return defaultVal;
        }

        public String stringParam(String key, String defaultVal) {
            Object v = params.get(key);
            return v != null ? v.toString() : defaultVal;
        }
    }

    public static final class WindowUtils {
        private WindowUtils() {}

        public record MergedWindow(Instant firstSeen, Instant lastSeen, List<CloudLog> events) {}

        public static List<MergedWindow> findMergedCountWindows(
                List<CloudLog> sortedEvents, int windowMinutes, int threshold) {
            List<MergedWindow> result = new ArrayList<>();
            if (sortedEvents == null || sortedEvents.isEmpty() || threshold <= 0) {
                return result;
            }

            Duration win = Duration.ofMinutes(windowMinutes);
            int left = 0;
            int activeStartIdx = -1;
            int activeEndIdx = -1;

            for (int right = 0; right < sortedEvents.size(); right++) {
                Instant rTime = sortedEvents.get(right).getEventTime();
                while (left <= right && Duration.between(sortedEvents.get(left).getEventTime(), rTime).compareTo(win) > 0) {
                    left++;
                }
                int count = right - left + 1;
                if (count >= threshold) {
                    if (activeStartIdx == -1) {
                        activeStartIdx = left;
                        activeEndIdx = right;
                    } else if (sortedEvents.get(left).getEventTime().isBefore(sortedEvents.get(activeEndIdx).getEventTime())
                            || sortedEvents.get(left).getEventTime().equals(sortedEvents.get(activeEndIdx).getEventTime())) {
                        activeEndIdx = Math.max(activeEndIdx, right);
                    } else {
                        result.add(buildWindow(sortedEvents, activeStartIdx, activeEndIdx));
                        activeStartIdx = left;
                        activeEndIdx = right;
                    }
                }
            }

            if (activeStartIdx != -1) {
                result.add(buildWindow(sortedEvents, activeStartIdx, activeEndIdx));
            }

            return result;
        }

        private static MergedWindow buildWindow(List<CloudLog> events, int startIdx, int endIdx) {
            List<CloudLog> slice = new ArrayList<>(events.subList(startIdx, endIdx + 1));
            return new MergedWindow(
                    slice.get(0).getEventTime(),
                    slice.get(slice.size() - 1).getEventTime(),
                    slice
            );
        }

        public static Severity escalateIfThreeX(Severity base, long observed, long threshold) {
            if (threshold > 0 && observed >= 3 * threshold) {
                return switch (base) {
                    case INFO -> Severity.LOW;
                    case LOW -> Severity.MEDIUM;
                    case MEDIUM -> Severity.HIGH;
                    case HIGH, CRITICAL -> Severity.CRITICAL;
                };
            }
            return base;
        }

        public static List<Long> sampleIds(List<CloudLog> events, int max) {
            List<Long> ids = new ArrayList<>();
            for (CloudLog c : events) {
                if (c.getId() != null) {
                    ids.add(c.getId());
                    if (ids.size() >= max) break;
                }
            }
            return ids;
        }
    }
}
