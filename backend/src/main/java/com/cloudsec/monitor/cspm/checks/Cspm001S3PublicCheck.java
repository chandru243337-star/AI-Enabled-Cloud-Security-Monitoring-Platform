package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm001S3PublicCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-001";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"S3_BUCKET".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        boolean publicAcl = config.path("publicAcl").asBoolean(false);
        boolean blockPublicAccess = config.path("blockPublicAccess").asBoolean(true);

        if (publicAcl || !blockPublicAccess) {
            String evidence = String.format("{\"publicAcl\":%s,\"blockPublicAccess\":%s}", publicAcl, blockPublicAccess);
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    "S3 bucket allows public access",
                    Severity.HIGH,
                    "publicAcl=" + publicAcl + ", blockPublicAccess=" + blockPublicAccess,
                    "publicAcl=false, blockPublicAccess=true",
                    evidence,
                    "S3 bucket '" + resource.getName() + "' has public ACL enabled or Block Public Access disabled.",
                    "Enable S3 Block Public Access and remove public ACL grants."
            ));
        }
        return List.of();
    }
}
