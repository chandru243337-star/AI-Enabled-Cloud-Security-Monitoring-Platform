package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;

import java.time.Instant;
import java.util.List;

/**
 * Pure in-memory finding output from a detection rule evaluation.
 */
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
