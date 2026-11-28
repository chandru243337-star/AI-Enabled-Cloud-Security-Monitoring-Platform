package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm002EncryptionDisabledCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-002";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (config == null) return List.of();

        String type = resource.getResourceType();
        if ("S3_BUCKET".equalsIgnoreCase(type)) {
            if (!config.path("encryptionEnabled").asBoolean(true)) {
                return List.of(CspmFindingBuilder.build(
                        resource,
                        ruleId(),
                        "S3 bucket default encryption disabled",
                        Severity.MEDIUM,
                        "encryptionEnabled=false",
                        "encryptionEnabled=true",
                        "{\"encryptionEnabled\":false}",
                        "S3 bucket '" + resource.getName() + "' does not have default encryption enabled.",
                        "Enable default server-side encryption (SSE-S3 or SSE-KMS)."
                ));
            }
        } else if ("RDS_INSTANCE".equalsIgnoreCase(type)) {
            if (!config.path("storageEncrypted").asBoolean(true)) {
                return List.of(CspmFindingBuilder.build(
                        resource,
                        ruleId(),
                        "RDS instance storage encryption disabled",
                        Severity.MEDIUM,
                        "storageEncrypted=false",
                        "storageEncrypted=true",
                        "{\"storageEncrypted\":false}",
                        "RDS instance '" + resource.getName() + "' does not have storage encryption enabled.",
                        "Enable KMS storage encryption on RDS instance."
                ));
            }
        }
        return List.of();
    }
}
