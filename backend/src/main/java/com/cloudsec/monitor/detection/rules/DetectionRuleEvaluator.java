package com.cloudsec.monitor.detection.rules;

import java.util.List;

/**
 * Pure function interface for all rule-based anomaly and intrusion detection rules.
 */
public interface DetectionRuleEvaluator {
    String ruleId();
    List<FindingDraft> evaluate(RuleContext ctx);
}
