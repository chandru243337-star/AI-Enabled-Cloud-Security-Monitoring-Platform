package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Sliding-window and severity helpers for detection rules.
 */
public final class WindowUtils {

    private WindowUtils() {}

    public record MergedWindow(Instant firstSeen, Instant lastSeen, List<CloudLog> events) {}

    /**
     * Given a time-sorted list of events for a single group key, finds all windows
     * of length <= windowMinutes where event count >= threshold, and merges overlapping
     * or adjacent qualifying windows into single bursts.
     */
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
                    // Overlapping window in time: extend
                    activeEndIdx = Math.max(activeEndIdx, right);
                } else {
                    // Disjoint window: flush previous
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

    /**
     * Escalates severity by 1 level (capped at CRITICAL) if observed >= 3 * threshold.
     */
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
