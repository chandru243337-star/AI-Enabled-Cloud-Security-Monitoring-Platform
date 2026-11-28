package com.cloudsec.monitor.correlation;

import com.cloudsec.monitor.common.Severity;

import java.util.ArrayList;
import java.util.List;

/**
 * Deterministic severity escalation model for correlated SecurityEvents:
 * R1: Base = highest member finding severity.
 * R2: +1 level if group contains >= 3 distinct rule IDs.
 * R3: +1 level if a group resource key matches an active CSPM finding of severity >= HIGH.
 * Capped at CRITICAL.
 */
public final class SeverityModel {

    private SeverityModel() {}

    public record Result(Severity severity, List<String> appliedRules) {}

    public static Result calculate(Severity highestMember, int distinctRuleCount, boolean hasHighCspmMatch) {
        List<String> applied = new ArrayList<>();
        Severity current = highestMember != null ? highestMember : Severity.INFO;
        applied.add("R1:base=" + current.name());

        if (distinctRuleCount >= 3) {
            current = escalate(current);
            applied.add("R2:distinctRules=" + distinctRuleCount + "->+1");
        }
        if (hasHighCspmMatch) {
            current = escalate(current);
            applied.add("R3:activeHighCspmMatch->+1");
        }
        return new Result(current, applied);
    }

    public static Severity escalate(Severity s) {
        return switch (s) {
            case INFO -> Severity.LOW;
            case LOW -> Severity.MEDIUM;
            case MEDIUM -> Severity.HIGH;
            case HIGH, CRITICAL -> Severity.CRITICAL;
        };
    }
}
