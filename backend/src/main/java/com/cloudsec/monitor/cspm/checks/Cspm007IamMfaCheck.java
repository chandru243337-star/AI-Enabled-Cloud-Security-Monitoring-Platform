package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm007IamMfaCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-007";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"IAM_USER".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        boolean consoleAccess = config.path("consoleAccess").asBoolean(false);
        boolean mfaEnabled = config.path("mfaEnabled").asBoolean(true);
        boolean isAdmin = config.path("isAdmin").asBoolean(false);

        if (consoleAccess && !mfaEnabled) {
            Severity sev = isAdmin ? Severity.HIGH : Severity.MEDIUM;
            String evidence = String.format("{\"consoleAccess\":true,\"mfaEnabled\":false,\"isAdmin\":%s}", isAdmin);
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    "IAM user with console access has MFA disabled",
                    sev,
                    "consoleAccess=true, mfaEnabled=false",
                    "mfaEnabled=true",
                    evidence,
                    "IAM user '" + resource.getName() + "' can sign in to the console without multi-factor authentication.",
                    "Enforce MFA for all console-enabled IAM users."
            ));
        }
        return List.of();
    }
}
