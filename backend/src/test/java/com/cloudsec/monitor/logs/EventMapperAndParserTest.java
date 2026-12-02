package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.logs.LogParsers.CloudTrailParser;
import com.cloudsec.monitor.logs.LogParsers.EventMapper;
import com.cloudsec.monitor.logs.LogParsers.ParsedLogRecord;
import com.cloudsec.monitor.logs.LogParsers.VpcFlowParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class EventMapperAndParserTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final CloudTrailParser cloudTrailParser = new CloudTrailParser(objectMapper);
    private final VpcFlowParser vpcFlowParser = new VpcFlowParser(objectMapper);
    private final EventMapper eventMapper = new EventMapper();

    private CloudLog parseAndMapSingleCt(String json) {
        CloudTrailParser.ParseResult res = cloudTrailParser.parse(json.getBytes(StandardCharsets.UTF_8));
        assertThat(res.errors()).isEmpty();
        assertThat(res.records()).hasSize(1);
        return eventMapper.map(res.records().get(0), 1L, Provenance.SAMPLE);
    }

    @Test
    void cloudTrail_consoleLoginSuccess_mapsToAuthenticationSuccess() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"ConsoleLogin\",\"eventSource\":\"signin.amazonaws.com\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"alice\"},\"responseElements\":{\"ConsoleLogin\":\"Success\"}}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.AUTHENTICATION);
        assertThat(log.getOutcome()).isEqualTo(Outcome.SUCCESS);
        assertThat(log.getActor()).isEqualTo("alice");
        assertThat(log.getSeverity()).isEqualTo(Severity.INFO);
    }

    @Test
    void cloudTrail_consoleLoginFailure_mapsToAuthenticationFailure() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"ConsoleLogin\",\"eventSource\":\"signin.amazonaws.com\",\"userIdentity\":{\"type\":\"IAMUser\",\"userName\":\"alice\"},\"responseElements\":{\"ConsoleLogin\":\"Failure\"}}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.AUTHENTICATION);
        assertThat(log.getOutcome()).isEqualTo(Outcome.FAILURE);
    }

    @Test
    void cloudTrail_consoleLoginFallbackErrorCode_mapsToAuthenticationFailure() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"ConsoleLogin\",\"errorCode\":\"Failed authentication\"}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.AUTHENTICATION);
        assertThat(log.getOutcome()).isEqualTo(Outcome.FAILURE);
    }

    @Test
    void cloudTrail_authorizationErrors_mapToAuthorizationDenied() {
        for (String code : new String[]{"AccessDenied", "UnauthorizedOperation", "AuthFailure", "Client.UnauthorizedOperation", "S3.AccessDenied"}) {
            String json = String.format("{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"GetObject\",\"eventSource\":\"s3.amazonaws.com\",\"errorCode\":\"%s\"}", code);
            CloudLog log = parseAndMapSingleCt(json);
            assertThat(log.getEventCategory()).isEqualTo(EventCategory.AUTHORIZATION);
            assertThat(log.getOutcome()).isEqualTo(Outcome.DENIED);
        }
    }

    @Test
    void cloudTrail_iamChange_mapsToIamChange() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"CreateUser\",\"eventSource\":\"iam.amazonaws.com\",\"userIdentity\":{\"type\":\"IAMUser\",\"arn\":\"arn:aws:iam::123456789012:user/admin-bob\"}}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.IAM_CHANGE);
        assertThat(log.getOutcome()).isEqualTo(Outcome.SUCCESS);
        assertThat(log.getActor()).isEqualTo("admin-bob");
    }

    @Test
    void cloudTrail_configChange_mapsToConfigChange() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"StopLogging\",\"eventSource\":\"cloudtrail.amazonaws.com\",\"userIdentity\":{\"type\":\"Root\"},\"requestParameters\":{\"trailName\":\"main-trail\"}}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.CONFIG_CHANGE);
        assertThat(log.getActor()).isEqualTo("root");
        assertThat(log.getResource()).isEqualTo("main-trail");
    }

    @Test
    void cloudTrail_s3DataAccess_mapsToDataAccess() {
        String json = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"GetObject\",\"eventSource\":\"s3.amazonaws.com\",\"requestParameters\":{\"bucketName\":\"csm-app-data\"}}";
        CloudLog log = parseAndMapSingleCt(json);
        assertThat(log.getEventCategory()).isEqualTo(EventCategory.DATA_ACCESS);
        assertThat(log.getResource()).isEqualTo("csm-app-data");
    }

    @Test
    void cloudTrail_otherWithAndWithoutSource_mapsToResourceMgmtOrOther() {
        String withSource = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"DescribeInstances\",\"eventSource\":\"ec2.amazonaws.com\",\"requestParameters\":{\"instanceId\":\"i-123\"}}";
        CloudLog log1 = parseAndMapSingleCt(withSource);
        assertThat(log1.getEventCategory()).isEqualTo(EventCategory.RESOURCE_MGMT);
        assertThat(log1.getResource()).isEqualTo("i-123");

        String withoutSource = "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"CustomEvent\"}";
        CloudLog log2 = parseAndMapSingleCt(withoutSource);
        assertThat(log2.getEventCategory()).isEqualTo(EventCategory.OTHER);
    }

    @Test
    void cloudTrail_invalidTimestampAndNonIpSourceIp_handledSafely() {
        String json = "{\"Records\":[" +
                "{\"eventTime\":\"not-a-timestamp\",\"eventName\":\"ConsoleLogin\"}," +
                "{\"eventTime\":\"2026-03-10T10:00:00Z\",\"eventName\":\"DescribeInstances\",\"sourceIPAddress\":\"AWS Internal\"}" +
                "]}";
        CloudTrailParser.ParseResult res = cloudTrailParser.parse(json.getBytes(StandardCharsets.UTF_8));
        assertThat(res.errors()).hasSize(1);
        assertThat(res.records()).hasSize(1);
        assertThat(res.records().get(0).sourceIp()).isNull();
    }

    @Test
    void vpcFlow_validAndInvalidRows_parsedAndMappedCorrectly() {
        String csv = "version,account_id,interface_id,srcaddr,dstaddr,srcport,dstport,protocol,packets,bytes,start,end,action,log_status\n" +
                "2,123456789012,eni-1,203.0.113.99,10.0.1.15,45000,22,6,1,60,1773145800,1773145801,REJECT,OK\n" +
                "2,123456789012,eni-1,10.0.1.10,10.0.2.10,-,-,17,5,500,1773145800,1773145810,ACCEPT,OK\n" +
                "2,123456789012,eni-1,bad-ip,10.0.2.10,100,80,6,1,60,1773145800,1773145810,ACCEPT,OK\n" +
                "2,123456789012,eni-1,10.0.1.10,10.0.2.10,100,80,6,1,60,not-epoch,1773145810,ACCEPT,OK\n";

        CloudTrailParser.ParseResult res = vpcFlowParser.parse(csv.getBytes(StandardCharsets.UTF_8));
        assertThat(res.records()).hasSize(2);
        assertThat(res.errors()).hasSize(2);

        ParsedLogRecord r0 = res.records().get(0);
        CloudLog log0 = eventMapper.map(r0, 2L, Provenance.SAMPLE);
        assertThat(log0.getEventCategory()).isEqualTo(EventCategory.NETWORK_FLOW);
        assertThat(log0.getEventName()).isEqualTo("NetworkFlow");
        assertThat(log0.getOutcome()).isEqualTo(Outcome.DENIED);
        assertThat(log0.getProtocol()).isEqualTo("TCP");
        assertThat(log0.getDestPort()).isEqualTo(22);
        assertThat(log0.getActor()).isNull();

        ParsedLogRecord r1 = res.records().get(1);
        CloudLog log1 = eventMapper.map(r1, 2L, Provenance.SAMPLE);
        assertThat(log1.getOutcome()).isEqualTo(Outcome.ALLOWED);
        assertThat(log1.getProtocol()).isEqualTo("UDP");
        assertThat(log1.getSourcePort()).isNull();
        assertThat(log1.getDestPort()).isNull();
    }
}
