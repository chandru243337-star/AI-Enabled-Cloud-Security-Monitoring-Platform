package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.HashUtils;
import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;

import java.time.Instant;

final class CspmFindingBuilder {
    private CspmFindingBuilder() {}

    static Finding build(
            ConfigResource resource,
            String ruleId,
            String title,
            Severity severity,
            String observedValue,
            String thresholdValue,
            String evidenceJson,
            String explanation,
            String recommendedAction
    ) {
        Instant now = Instant.now();
        Provenance prov = resource.getProvenance() != null ? resource.getProvenance() : Provenance.SAMPLE;

        Finding f = new Finding();
        f.setCategory("CSPM");
        f.setRuleId(ruleId);
        f.setTitle(title);
        f.setSeverity(severity);
        f.setEntityType("RESOURCE");
        f.setEntityKey("resource:" + resource.getResourceId());
        f.setFirstSeen(now);
        f.setLastSeen(now);
        f.setObservedValue(observedValue);
        f.setThresholdValue(thresholdValue);
        f.setEvidenceJson(evidenceJson);
        f.setExplanation(explanation);
        f.setRecommendedAction(recommendedAction);
        f.setResourceType(resource.getResourceType());
        f.setResourceName(resource.getName());
        f.setActive(true);
        f.setProvenance(prov);
        f.setDedupeKey(HashUtils.sha256(ruleId + "|" + resource.getResourceId() + "|" + prov.name()));
        f.setCreatedAt(now);
        f.setUpdatedAt(now);
        return f;
    }
}
