package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.CommonUtils.IpUtils;
import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.*;

public final class LogParsers {
    private LogParsers() {}

    public record ParsedLogRecord(
            String sourceType,
            Instant eventTime,
            String eventName,
            String eventSource,
            String actor,
            String actorType,
            String sourceIp,
            String destIp,
            Integer sourcePort,
            Integer destPort,
            String protocol,
            Long bytes,
            Long packets,
            String action,
            String region,
            String resource,
            String errorCode,
            String severityHint,
            String rawJson,
            Map<String, Object> attributes
    ) {}

    @Component
    public static class EventMapper {

        private static final Set<String> AUTHZ_ERROR_CODES = Set.of(
                "AccessDenied",
                "UnauthorizedOperation",
                "AuthFailure",
                "Client.UnauthorizedOperation"
        );

        private static final Set<String> IAM_CHANGE_EVENTS = Set.of(
                "CreateUser",
                "CreateAccessKey",
                "AttachUserPolicy",
                "PutUserPolicy",
                "CreateRole",
                "CreateLoginProfile",
                "DeleteUser"
        );

        private static final Set<String> CONFIG_CHANGE_EVENTS = Set.of(
                "StopLogging",
                "DeleteTrail",
                "UpdateTrail",
                "DeleteFlowLogs",
                "DeleteDetector",
                "PutBucketPolicy",
                "PutBucketAcl",
                "DeletePublicAccessBlock",
                "AuthorizeSecurityGroupIngress"
        );

        private static final Set<String> S3_DATA_ACCESS_EVENTS = Set.of(
                "GetObject",
                "PutObject",
                "ListBucket",
                "DeleteObject"
        );

        public CloudLog map(ParsedLogRecord rec, Long uploadId, Provenance provenance) {
            CloudLog log = new CloudLog();
            log.setUploadId(uploadId);
            log.setSourceType(rec.sourceType());
            log.setProvenance(provenance != null ? provenance : Provenance.SAMPLE);
            log.setEventTime(rec.eventTime());
            log.setEventName(rec.eventName());
            log.setEventSource(rec.eventSource());
            log.setActor(rec.actor());
            log.setActorType(rec.actorType());
            log.setSourceIp(rec.sourceIp());
            log.setDestIp(rec.destIp());
            log.setSourcePort(rec.sourcePort());
            log.setDestPort(rec.destPort());
            log.setProtocol(rec.protocol());
            log.setBytes(rec.bytes());
            log.setPackets(rec.packets());
            log.setAction(rec.action());
            log.setRegion(rec.region());
            log.setResource(rec.resource());
            log.setErrorCode(rec.errorCode());
            log.setRawJson(rec.rawJson());
            log.setIngestedAt(Instant.now());

            if ("VPC_FLOW".equals(rec.sourceType())) {
                log.setEventCategory(EventCategory.NETWORK_FLOW);
                log.setEventName("NetworkFlow");
                log.setActor(null);
                if ("ACCEPT".equalsIgnoreCase(rec.action())) {
                    log.setOutcome(Outcome.ALLOWED);
                } else if ("REJECT".equalsIgnoreCase(rec.action())) {
                    log.setOutcome(Outcome.DENIED);
                } else {
                    log.setOutcome(Outcome.UNKNOWN);
                }
                log.setSeverity(Severity.INFO);
            } else {
                applyCloudTrailRules(rec, log);
            }

            log.setDedupeHash(computeDedupeHash(log));
            return log;
        }

        private void applyCloudTrailRules(ParsedLogRecord rec, CloudLog log) {
            String eventName = rec.eventName();
            String eventSource = rec.eventSource();
            String errorCode = rec.errorCode();

            EventCategory category;
            Outcome outcome = null;

            if ("ConsoleLogin".equals(eventName)) {
                category = EventCategory.AUTHENTICATION;
                Object consoleLoginAttr = rec.attributes() != null ? rec.attributes().get("ConsoleLogin") : null;
                if (consoleLoginAttr != null) {
                    String cl = consoleLoginAttr.toString();
                    if ("Success".equalsIgnoreCase(cl)) {
                        outcome = Outcome.SUCCESS;
                    } else if ("Failure".equalsIgnoreCase(cl)) {
                        outcome = Outcome.FAILURE;
                    }
                }
                if (outcome == null) {
                    outcome = (errorCode == null || errorCode.isBlank()) ? Outcome.SUCCESS : Outcome.FAILURE;
                }
            } else if (isAuthorizationDenied(errorCode)) {
                category = EventCategory.AUTHORIZATION;
                outcome = Outcome.DENIED;
            } else if ("iam.amazonaws.com".equalsIgnoreCase(eventSource) && IAM_CHANGE_EVENTS.contains(eventName)) {
                category = EventCategory.IAM_CHANGE;
            } else if (CONFIG_CHANGE_EVENTS.contains(eventName)) {
                category = EventCategory.CONFIG_CHANGE;
            } else if (isS3Source(eventSource) && S3_DATA_ACCESS_EVENTS.contains(eventName)) {
                category = EventCategory.DATA_ACCESS;
            } else if (eventSource != null && !eventSource.isBlank()) {
                category = EventCategory.RESOURCE_MGMT;
            } else {
                category = EventCategory.OTHER;
            }

            if (outcome == null) {
                outcome = (errorCode == null || errorCode.isBlank()) ? Outcome.SUCCESS : Outcome.FAILURE;
            }

            log.setEventCategory(category);
            log.setOutcome(outcome);
            log.setSeverity(parseSeverity(rec.severityHint()));
        }

        private boolean isAuthorizationDenied(String errorCode) {
            if (errorCode == null || errorCode.isBlank()) {
                return false;
            }
            return AUTHZ_ERROR_CODES.contains(errorCode) || errorCode.endsWith(".AccessDenied");
        }

        private boolean isS3Source(String eventSource) {
            if (eventSource == null) return false;
            String lower = eventSource.toLowerCase();
            return "s3".equals(lower) || lower.startsWith("s3.");
        }

        private Severity parseSeverity(String hint) {
            if (hint == null || hint.isBlank()) return Severity.INFO;
            try {
                return Severity.valueOf(hint.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                return Severity.INFO;
            }
        }

        public static String computeDedupeHash(CloudLog log) {
            String raw = String.join("|",
                    nullToEmpty(log.getSourceType()),
                    log.getEventTime() != null ? log.getEventTime().toString() : "",
                    nullToEmpty(log.getEventName()),
                    nullToEmpty(log.getActor()),
                    nullToEmpty(log.getSourceIp()),
                    nullToEmpty(log.getDestIp()),
                    log.getDestPort() != null ? log.getDestPort().toString() : "",
                    nullToEmpty(log.getRawJson())
            );
            return HashUtils.sha256(raw);
        }

        private static String nullToEmpty(String s) {
            return s == null ? "" : s;
        }
    }

    @Component
    public static class CloudTrailParser {

        private final ObjectMapper objectMapper;

        public CloudTrailParser(ObjectMapper objectMapper) {
            this.objectMapper = objectMapper;
        }

        public ParseResult parse(byte[] bytes) {
            String content = new String(bytes, StandardCharsets.UTF_8).trim();
            if (content.isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CloudTrail file is empty");
            }

            List<ParsedLogRecord> records = new ArrayList<>();
            List<String> errors = new ArrayList<>();

            try {
                if (content.startsWith("{")) {
                    JsonNode root = objectMapper.readTree(content);
                    if (root.has("Records") && root.get("Records").isArray()) {
                        int idx = 0;
                        for (JsonNode node : root.get("Records")) {
                            parseNode(node, "Record " + idx, records, errors);
                            idx++;
                        }
                    } else if (root.has("eventTime") || root.has("eventName")) {
                        parseNode(root, "Record 0", records, errors);
                    } else {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "CloudTrail JSON missing 'Records' array");
                    }
                } else if (content.startsWith("[")) {
                    JsonNode arrayNode = objectMapper.readTree(content);
                    int idx = 0;
                    for (JsonNode node : arrayNode) {
                        parseNode(node, "Record " + idx, records, errors);
                        idx++;
                    }
                } else {
                    String[] lines = content.split("\\r?\\n");
                    for (int i = 0; i < lines.length; i++) {
                        String line = lines[i].trim();
                        if (line.isEmpty()) continue;
                        try {
                            JsonNode node = objectMapper.readTree(line);
                            parseNode(node, "Line " + (i + 1), records, errors);
                        } catch (Exception ex) {
                            errors.add("Line " + (i + 1) + ": Malformed JSON record");
                        }
                    }
                }
            } catch (ResponseStatusException rse) {
                throw rse;
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Malformed CloudTrail JSON content");
            }

            return new ParseResult(records, errors);
        }

        private void parseNode(JsonNode node, String label, List<ParsedLogRecord> records, List<String> errors) {
            if (node == null || !node.isObject()) {
                errors.add(label + ": Record is not a JSON object");
                return;
            }

            String eventTimeStr = textOrNull(node, "eventTime");
            String eventName = textOrNull(node, "eventName");

            if (eventTimeStr == null || eventName == null) {
                errors.add(label + ": Missing required eventTime or eventName");
                return;
            }

            Instant eventTime;
            try {
                eventTime = OffsetDateTime.parse(eventTimeStr).toInstant();
            } catch (Exception e) {
                try {
                    eventTime = Instant.parse(eventTimeStr);
                } catch (Exception e2) {
                    errors.add(label + ": Invalid ISO-8601 eventTime '" + eventTimeStr + "'");
                    return;
                }
            }

            String eventSource = textOrNull(node, "eventSource");
            String region = textOrNull(node, "awsRegion");
            String rawIp = textOrNull(node, "sourceIPAddress");
            String sourceIp = (rawIp != null && IpUtils.isValidIp(rawIp)) ? rawIp.trim() : null;
            String errorCode = textOrNull(node, "errorCode");
            String severityHint = textOrNull(node, "severity");

            JsonNode userIdentity = node.get("userIdentity");
            String actor = null;
            String actorType = null;
            if (userIdentity != null && userIdentity.isObject()) {
                actorType = textOrNull(userIdentity, "type");
                String userName = textOrNull(userIdentity, "userName");
                String arn = textOrNull(userIdentity, "arn");
                if (userName != null) {
                    actor = userName;
                } else if (arn != null) {
                    int slashIdx = arn.lastIndexOf('/');
                    int colonIdx = arn.lastIndexOf(':');
                    int splitIdx = Math.max(slashIdx, colonIdx);
                    actor = (splitIdx >= 0 && splitIdx < arn.length() - 1) ? arn.substring(splitIdx + 1) : arn;
                } else if ("Root".equalsIgnoreCase(actorType)) {
                    actor = "root";
                } else {
                    actor = actorType;
                }
            }

            String resource = null;
            JsonNode reqParams = node.get("requestParameters");
            if (reqParams != null && reqParams.isObject()) {
                resource = firstNonNull(
                        textOrNull(reqParams, "bucketName"),
                        textOrNull(reqParams, "instanceId"),
                        textOrNull(reqParams, "trailName")
                );
            }

            Map<String, Object> attrs = new HashMap<>();
            JsonNode respElems = node.get("responseElements");
            if (respElems != null && respElems.isObject()) {
                String consoleLogin = textOrNull(respElems, "ConsoleLogin");
                if (consoleLogin != null) {
                    attrs.put("ConsoleLogin", consoleLogin);
                }
            }

            records.add(new ParsedLogRecord(
                    "CLOUDTRAIL",
                    eventTime,
                    eventName,
                    eventSource,
                    actor,
                    actorType,
                    sourceIp,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null,
                    region,
                    resource,
                    errorCode,
                    severityHint,
                    node.toString(),
                    attrs
            ));
        }

        private static String textOrNull(JsonNode node, String field) {
            JsonNode child = node.get(field);
            if (child == null || child.isNull()) return null;
            String text = child.asText();
            return (text == null || text.isBlank()) ? null : text.trim();
        }

        private static String firstNonNull(String... values) {
            for (String v : values) {
                if (v != null && !v.isBlank()) return v;
            }
            return null;
        }

        public record ParseResult(List<ParsedLogRecord> records, List<String> errors) {}
    }

    @Component
    public static class VpcFlowParser {

        private final ObjectMapper objectMapper;

        public VpcFlowParser(ObjectMapper objectMapper) {
            this.objectMapper = objectMapper;
        }

        public CloudTrailParser.ParseResult parse(byte[] bytes) {
            List<ParsedLogRecord> records = new ArrayList<>();
            List<String> errors = new ArrayList<>();

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.UTF_8));
                 CSVParser parser = CSVFormat.DEFAULT.builder()
                         .setHeader()
                         .setSkipHeaderRecord(true)
                         .setIgnoreHeaderCase(true)
                         .setTrim(true)
                         .build()
                         .parse(reader)) {

                Map<String, Integer> headerMap = parser.getHeaderMap();
                if (headerMap == null || !hasRequiredHeaders(headerMap)) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "VPC Flow CSV missing required headers (srcaddr, dstaddr, start, action)");
                }

                int rowIndex = 1;
                for (CSVRecord record : parser) {
                    rowIndex++;
                    try {
                        String srcaddr = valueOrNull(record, "srcaddr");
                        String dstaddr = valueOrNull(record, "dstaddr");
                        String startStr = valueOrNull(record, "start");
                        String action = valueOrNull(record, "action");

                        if (srcaddr == null || dstaddr == null || startStr == null || action == null) {
                            errors.add("Row " + rowIndex + ": Missing required VPC flow fields (srcaddr, dstaddr, start, action)");
                            continue;
                        }

                        if (!IpUtils.isValidIp(srcaddr) || !IpUtils.isValidIp(dstaddr)) {
                            errors.add("Row " + rowIndex + ": Invalid IP address in srcaddr or dstaddr");
                            continue;
                        }

                        Instant eventTime;
                        try {
                            long epochSec = Long.parseLong(startStr);
                            eventTime = Instant.ofEpochSecond(epochSec);
                        } catch (NumberFormatException nfe) {
                            errors.add("Row " + rowIndex + ": Invalid epoch seconds in 'start'");
                            continue;
                        }

                        Integer srcPort = parseIntOrNull(valueOrNull(record, "srcport"));
                        Integer dstPort = parseIntOrNull(valueOrNull(record, "dstport"));
                        Long packets = parseLongOrNull(valueOrNull(record, "packets"));
                        Long flowBytes = parseLongOrNull(valueOrNull(record, "bytes"));
                        String protocol = mapProtocol(valueOrNull(record, "protocol"));
                        String interfaceId = valueOrNull(record, "interface_id");
                        String normalizedAction = action.toUpperCase();

                        records.add(new ParsedLogRecord(
                                "VPC_FLOW",
                                eventTime,
                                "NetworkFlow",
                                "vpc-flow-logs",
                                null,
                                null,
                                srcaddr,
                                dstaddr,
                                srcPort,
                                dstPort,
                                protocol,
                                flowBytes,
                                packets,
                                normalizedAction,
                                null,
                                interfaceId,
                                null,
                                null,
                                objectMapper.writeValueAsString(record.toMap()),
                                Map.of()
                        ));
                    } catch (Exception ex) {
                        errors.add("Row " + rowIndex + ": Invalid CSV record format");
                    }
                }
            } catch (ResponseStatusException rse) {
                throw rse;
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Malformed VPC Flow CSV content");
            }

            return new CloudTrailParser.ParseResult(records, errors);
        }

        private boolean hasRequiredHeaders(Map<String, Integer> headerMap) {
            return containsIgnoreCase(headerMap, "srcaddr")
                    && containsIgnoreCase(headerMap, "dstaddr")
                    && containsIgnoreCase(headerMap, "start")
                    && containsIgnoreCase(headerMap, "action");
        }

        private boolean containsIgnoreCase(Map<String, Integer> map, String key) {
            return map.keySet().stream().anyMatch(k -> k.equalsIgnoreCase(key));
        }

        private static String valueOrNull(CSVRecord record, String column) {
            if (!record.isMapped(column)) return null;
            String val = record.get(column);
            if (val == null || val.isBlank() || "-".equals(val.trim())) {
                return null;
            }
            return val.trim();
        }

        private static Integer parseIntOrNull(String val) {
            if (val == null) return null;
            try {
                return Integer.parseInt(val);
            } catch (NumberFormatException e) {
                return null;
            }
        }

        private static Long parseLongOrNull(String val) {
            if (val == null) return null;
            try {
                return Long.parseLong(val);
            } catch (NumberFormatException e) {
                return null;
            }
        }

        private static String mapProtocol(String proto) {
            if (proto == null) return null;
            return switch (proto) {
                case "6" -> "TCP";
                case "17" -> "UDP";
                case "1" -> "ICMP";
                default -> proto;
            };
        }
    }
}
