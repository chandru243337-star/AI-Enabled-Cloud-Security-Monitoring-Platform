package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.Set;

public final class CspmChecks {
    private CspmChecks() {}

    public interface CspmCheck {
        String ruleId();
        List<Finding> evaluate(ConfigResource resource, JsonNode config);
    }

    static final class CspmFindingBuilder {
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

    @Component
    public static class Cspm001S3PublicCheck implements CspmCheck {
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

    @Component
    public static class Cspm002EncryptionDisabledCheck implements CspmCheck {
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

    @Component
    public static class Cspm003OpenIngressCheck implements CspmCheck {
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

    @Component
    public static class Cspm004WildcardIamCheck implements CspmCheck {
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

    @Component
    public static class Cspm005CloudTrailLoggingCheck implements CspmCheck {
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

    @Component
    public static class Cspm006RdsPublicCheck implements CspmCheck {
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

    @Component
    public static class Cspm007IamMfaCheck implements CspmCheck {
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

    @Component
    public static class Cspm008S3AccessLoggingCheck implements CspmCheck {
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
}
