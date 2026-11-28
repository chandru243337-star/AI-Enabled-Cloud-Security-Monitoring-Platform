package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm008S3AccessLoggingCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-008";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"S3_BUCKET".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        if (!config.path("accessLoggingEnabled").asBoolean(true)) {
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    "S3 bucket access logging is disabled",
                    Severity.LOW,
                    "accessLoggingEnabled=false",
                    "accessLoggingEnabled=true",
                    "{\"accessLoggingEnabled\":false}",
                    "S3 bucket '" + resource.getName() + "' does not have server access logging enabled.",
                    "Enable S3 server access logging to a dedicated log archive bucket."
            ));
        }
        return List.of();
    }
}
