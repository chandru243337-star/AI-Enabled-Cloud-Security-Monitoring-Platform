package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm006RdsPublicCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-006";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"RDS_INSTANCE".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        if (config.path("publiclyAccessible").asBoolean(false)) {
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    "RDS instance is publicly accessible",
                    Severity.HIGH,
                    "publiclyAccessible=true",
                    "publiclyAccessible=false",
                    "{\"publiclyAccessible\":true}",
                    "RDS database '" + resource.getName() + "' has public accessibility enabled.",
                    "Disable public accessibility and place the RDS instance in private subnets."
            ));
        }
        return List.of();
    }
}
