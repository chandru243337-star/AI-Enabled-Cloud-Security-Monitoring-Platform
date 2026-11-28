package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class Cspm004WildcardIamCheck implements CspmCheck {
    @Override
    public String ruleId() {
        return "CSPM-004";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"IAM_POLICY".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        JsonNode statements = config.get("statements");
        if (statements == null || !statements.isArray()) {
            return List.of();
        }

        for (JsonNode stmt : statements) {
            String effect = stmt.path("effect").asText("");
            if (!"Allow".equalsIgnoreCase(effect)) continue;
            if (containsWildcard(stmt.get("actions")) && containsWildcard(stmt.get("resources"))) {
                return List.of(CspmFindingBuilder.build(
                        resource,
                        ruleId(),
                        "IAM policy grants full wildcard (*:*) administrative access",
                        Severity.HIGH,
                        "Allow * on *",
                        "Least-privilege scoped actions and resources",
                        stmt.toString(),
                        "IAM policy '" + resource.getName() + "' allows all actions (*) on all resources (*).",
                        "Replace wildcard permissions with least-privilege scoped actions and resource ARNs."
                ));
            }
        }
        return List.of();
    }

    private boolean containsWildcard(JsonNode arr) {
        if (arr == null || !arr.isArray()) return false;
        for (JsonNode n : arr) {
            if ("*".equals(n.asText())) return true;
        }
        return false;
    }
}
