package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm005CloudTrailLoggingCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-005";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"CLOUDTRAIL".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        if (!config.path("loggingEnabled").asBoolean(true)) {
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    "CloudTrail logging is disabled",
                    Severity.HIGH,
                    "loggingEnabled=false",
                    "loggingEnabled=true",
                    "{\"loggingEnabled\":false}",
                    "CloudTrail trail '" + resource.getName() + "' is not actively logging API activity.",
                    "Re-enable CloudTrail logging immediately and verify multi-region coverage."
            ));
        }
        return List.of();
    }
}
