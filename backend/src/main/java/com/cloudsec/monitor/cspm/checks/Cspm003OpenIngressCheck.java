package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

@Component
public class Cspm003OpenIngressCheck implements CspmCheck {

    private static final Set<Integer> SENSITIVE_PORTS = Set.of(22, 3389, 3306, 5432);

    @Override
    public String ruleId() {
        return "CSPM-003";
    }

    @Override
    public List<Finding> evaluate(ConfigResource resource, JsonNode config) {
        if (!"SECURITY_GROUP".equalsIgnoreCase(resource.getResourceType()) || config == null) {
            return List.of();
        }
        JsonNode rules = config.get("ingressRules");
        if (rules == null || !rules.isArray()) {
            return List.of();
        }

        Severity highest = null;
        JsonNode offendingRule = null;

        for (JsonNode rule : rules) {
            String cidr = rule.path("cidr").asText("");
            if (!"0.0.0.0/0".equals(cidr) && !"::/0".equals(cidr)) {
                continue;
            }
            String protocol = rule.path("protocol").asText("");
            int fromPort = rule.path("fromPort").asInt(-1);
            int toPort = rule.path("toPort").asInt(-1);

            if ("-1".equals(protocol) || (fromPort == 0 && toPort == 65535)) {
                highest = Severity.CRITICAL;
                offendingRule = rule;
                break;
            }

            boolean hitsSensitive = false;
            if (fromPort >= 0 && toPort >= fromPort) {
                for (int port : SENSITIVE_PORTS) {
                    if (port >= fromPort && port <= toPort) {
                        hitsSensitive = true;
                        break;
                    }
                }
            }
            if (hitsSensitive) {
                highest = Severity.HIGH;
                offendingRule = rule;
            }
        }

        if (highest != null && offendingRule != null) {
            return List.of(CspmFindingBuilder.build(
                    resource,
                    ruleId(),
                    highest == Severity.CRITICAL
                            ? "Security group allows unrestricted ingress on all ports"
                            : "Security group allows unrestricted ingress on sensitive management/DB port",
                    highest,
                    offendingRule.toString(),
                    "Restrict CIDR ranges away from 0.0.0.0/0 or ::/0 on sensitive/all ports",
                    offendingRule.toString(),
                    "Security group '" + resource.getName() + "' exposes sensitive or all ports to " + offendingRule.path("cidr").asText() + ".",
                    "Restrict ingress rules to trusted CIDR blocks or VPN/bastion ranges."
            ));
        }

        return List.of();
    }
}
