package com.cloudsec.monitor.cspm;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.cspm.checks.CspmChecks.*;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for all 8 CSPM check classes.
 * Each check has at least one positive (finding generated) and one negative (no finding) case.
 */
class CspmChecksTest {

    private final ObjectMapper mapper = new ObjectMapper();

    // ---- helpers --------------------------------------------------------

    private ConfigResource resource(String resourceId, String resourceType) {
        ConfigResource r = new ConfigResource();
        r.setResourceId(resourceId);
        r.setResourceType(resourceType);
        r.setName(resourceId);
        r.setRegion("us-east-1");
        r.setProvenance(Provenance.SAMPLE);
        r.setCreatedAt(Instant.now());
        return r;
    }

    // ---- CSPM-001 S3 Public Access --------------------------------------

    @Test
    void cspm001_publicAcl_true_generates_HIGH_finding() {
        Cspm001S3PublicCheck check = new Cspm001S3PublicCheck();
        ConfigResource r = resource("bucket-pub", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("publicAcl", true);
        cfg.put("blockPublicAccess", true);  // only publicAcl=true is enough

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-001");
    }

    @Test
    void cspm001_blockPublicAccess_false_generates_HIGH_finding() {
        Cspm001S3PublicCheck check = new Cspm001S3PublicCheck();
        ConfigResource r = resource("bucket-noblk", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("publicAcl", false);
        cfg.put("blockPublicAccess", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void cspm001_private_bucket_no_finding() {
        Cspm001S3PublicCheck check = new Cspm001S3PublicCheck();
        ConfigResource r = resource("bucket-priv", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("publicAcl", false);
        cfg.put("blockPublicAccess", true);

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    @Test
    void cspm001_non_s3_type_skipped() {
        Cspm001S3PublicCheck check = new Cspm001S3PublicCheck();
        ConfigResource r = resource("sg-123", "SECURITY_GROUP");
        assertThat(check.evaluate(r, mapper.createObjectNode())).isEmpty();
    }

    // ---- CSPM-002 Encryption Disabled ------------------------------------

    @Test
    void cspm002_s3_encryption_disabled_generates_MEDIUM() {
        Cspm002EncryptionDisabledCheck check = new Cspm002EncryptionDisabledCheck();
        ConfigResource r = resource("bucket-noenc", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("encryptionEnabled", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.MEDIUM);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-002");
    }

    @Test
    void cspm002_rds_storage_unencrypted_generates_MEDIUM() {
        Cspm002EncryptionDisabledCheck check = new Cspm002EncryptionDisabledCheck();
        ConfigResource r = resource("rds-noenc", "RDS_INSTANCE");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("storageEncrypted", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.MEDIUM);
    }

    @Test
    void cspm002_s3_encrypted_no_finding() {
        Cspm002EncryptionDisabledCheck check = new Cspm002EncryptionDisabledCheck();
        ConfigResource r = resource("bucket-enc", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("encryptionEnabled", true);
        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    @Test
    void cspm002_rds_encrypted_no_finding() {
        Cspm002EncryptionDisabledCheck check = new Cspm002EncryptionDisabledCheck();
        ConfigResource r = resource("rds-enc", "RDS_INSTANCE");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("storageEncrypted", true);
        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-003 Open Ingress ------------------------------------------

    private ObjectNode sgConfig(String protocol, int from, int to, String cidr) {
        ObjectNode cfg = mapper.createObjectNode();
        ArrayNode rules = mapper.createArrayNode();
        ObjectNode rule = mapper.createObjectNode();
        rule.put("protocol", protocol);
        rule.put("fromPort", from);
        rule.put("toPort", to);
        rule.put("cidr", cidr);
        rules.add(rule);
        cfg.set("ingressRules", rules);
        return cfg;
    }

    @Test
    void cspm003_allports_protocol_minus1_generates_CRITICAL() {
        Cspm003OpenIngressCheck check = new Cspm003OpenIngressCheck();
        ConfigResource r = resource("sg-all", "SECURITY_GROUP");
        ObjectNode cfg = sgConfig("-1", 0, 65535, "0.0.0.0/0");

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.CRITICAL);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-003");
    }

    @Test
    void cspm003_ssh_port22_open_generates_HIGH() {
        Cspm003OpenIngressCheck check = new Cspm003OpenIngressCheck();
        ConfigResource r = resource("sg-ssh", "SECURITY_GROUP");
        ObjectNode cfg = sgConfig("tcp", 22, 22, "0.0.0.0/0");

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void cspm003_https_443_only_no_finding() {
        Cspm003OpenIngressCheck check = new Cspm003OpenIngressCheck();
        ConfigResource r = resource("sg-https", "SECURITY_GROUP");
        ObjectNode cfg = sgConfig("tcp", 443, 443, "0.0.0.0/0");

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    @Test
    void cspm003_private_cidr_no_finding() {
        Cspm003OpenIngressCheck check = new Cspm003OpenIngressCheck();
        ConfigResource r = resource("sg-private", "SECURITY_GROUP");
        ObjectNode cfg = sgConfig("tcp", 22, 22, "10.0.0.0/8");

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-004 Wildcard IAM ------------------------------------------

    @Test
    void cspm004_allow_star_on_star_generates_HIGH() {
        Cspm004WildcardIamCheck check = new Cspm004WildcardIamCheck();
        ConfigResource r = resource("AdminPolicy", "IAM_POLICY");

        ObjectNode cfg = mapper.createObjectNode();
        ArrayNode stmts = mapper.createArrayNode();
        ObjectNode stmt = mapper.createObjectNode();
        stmt.put("effect", "Allow");
        ArrayNode actions = mapper.createArrayNode(); actions.add("*");
        ArrayNode resources = mapper.createArrayNode(); resources.add("*");
        stmt.set("actions", actions);
        stmt.set("resources", resources);
        stmts.add(stmt);
        cfg.set("statements", stmts);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-004");
    }

    @Test
    void cspm004_scoped_policy_no_finding() {
        Cspm004WildcardIamCheck check = new Cspm004WildcardIamCheck();
        ConfigResource r = resource("ReadOnlyPolicy", "IAM_POLICY");

        ObjectNode cfg = mapper.createObjectNode();
        ArrayNode stmts = mapper.createArrayNode();
        ObjectNode stmt = mapper.createObjectNode();
        stmt.put("effect", "Allow");
        ArrayNode actions = mapper.createArrayNode(); actions.add("s3:GetObject");
        ArrayNode resources = mapper.createArrayNode(); resources.add("arn:aws:s3:::bucket/*");
        stmt.set("actions", actions);
        stmt.set("resources", resources);
        stmts.add(stmt);
        cfg.set("statements", stmts);

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    @Test
    void cspm004_deny_wildcard_no_finding() {
        Cspm004WildcardIamCheck check = new Cspm004WildcardIamCheck();
        ConfigResource r = resource("DenyAll", "IAM_POLICY");

        ObjectNode cfg = mapper.createObjectNode();
        ArrayNode stmts = mapper.createArrayNode();
        ObjectNode stmt = mapper.createObjectNode();
        stmt.put("effect", "Deny"); // Deny, not Allow
        ArrayNode actions = mapper.createArrayNode(); actions.add("*");
        ArrayNode resources = mapper.createArrayNode(); resources.add("*");
        stmt.set("actions", actions);
        stmt.set("resources", resources);
        stmts.add(stmt);
        cfg.set("statements", stmts);

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-005 CloudTrail Logging ------------------------------------

    @Test
    void cspm005_logging_disabled_generates_HIGH() {
        Cspm005CloudTrailLoggingCheck check = new Cspm005CloudTrailLoggingCheck();
        ConfigResource r = resource("trail-off", "CLOUDTRAIL");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("loggingEnabled", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-005");
    }

    @Test
    void cspm005_logging_enabled_no_finding() {
        Cspm005CloudTrailLoggingCheck check = new Cspm005CloudTrailLoggingCheck();
        ConfigResource r = resource("trail-on", "CLOUDTRAIL");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("loggingEnabled", true);
        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-006 RDS Public --------------------------------------------

    @Test
    void cspm006_rds_publicly_accessible_generates_HIGH() throws Exception {
        Cspm006RdsPublicCheck check = new Cspm006RdsPublicCheck();
        ConfigResource r = resource("rds-pub", "RDS_INSTANCE");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("publiclyAccessible", true);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-006");
    }

    @Test
    void cspm006_rds_private_no_finding() throws Exception {
        Cspm006RdsPublicCheck check = new Cspm006RdsPublicCheck();
        ConfigResource r = resource("rds-priv", "RDS_INSTANCE");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("publiclyAccessible", false);
        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-007 IAM MFA -----------------------------------------------

    @Test
    void cspm007_console_no_mfa_non_admin_generates_MEDIUM() {
        Cspm007IamMfaCheck check = new Cspm007IamMfaCheck();
        ConfigResource r = resource("user-contractor", "IAM_USER");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("consoleAccess", true);
        cfg.put("mfaEnabled", false);
        cfg.put("isAdmin", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.MEDIUM);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-007");
    }

    @Test
    void cspm007_console_no_mfa_admin_generates_HIGH() {
        Cspm007IamMfaCheck check = new Cspm007IamMfaCheck();
        ConfigResource r = resource("user-admin", "IAM_USER");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("consoleAccess", true);
        cfg.put("mfaEnabled", false);
        cfg.put("isAdmin", true);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void cspm007_console_with_mfa_no_finding() {
        Cspm007IamMfaCheck check = new Cspm007IamMfaCheck();
        ConfigResource r = resource("user-mfa-ok", "IAM_USER");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("consoleAccess", true);
        cfg.put("mfaEnabled", true);
        cfg.put("isAdmin", true);

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    @Test
    void cspm007_no_console_access_no_finding() {
        Cspm007IamMfaCheck check = new Cspm007IamMfaCheck();
        ConfigResource r = resource("user-api-only", "IAM_USER");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("consoleAccess", false);
        cfg.put("mfaEnabled", false);
        cfg.put("isAdmin", true);

        assertThat(check.evaluate(r, cfg)).isEmpty();
    }

    // ---- CSPM-008 S3 Access Logging ------------------------------------

    @Test
    void cspm008_access_logging_disabled_generates_LOW() throws Exception {
        Cspm008S3AccessLoggingCheck check = new Cspm008S3AccessLoggingCheck();
        ConfigResource r = resource("bucket-nolog", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("accessLoggingEnabled", false);

        List<Finding> findings = check.evaluate(r, cfg);
        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).getSeverity()).isEqualTo(Severity.LOW);
        assertThat(findings.get(0).getRuleId()).isEqualTo("CSPM-008");
    }

    @Test
    void cspm008_access_logging_enabled_no_finding() throws Exception {
        Cspm008S3AccessLoggingCheck check = new Cspm008S3AccessLoggingCheck();
        ConfigResource r = resource("bucket-log", "S3_BUCKET");
        ObjectNode cfg = mapper.createObjectNode();
        cfg.put("accessLoggingEnabled", true);
        assertThat(check.evaluate(r, cfg)).isEmpty();
    }
}
