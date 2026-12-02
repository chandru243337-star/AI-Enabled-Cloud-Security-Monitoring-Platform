package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;

import java.time.Instant;
import java.util.List;

public final class LogDtos {
    private LogDtos() {}

    public record CloudLogDto(
            Long id,
            Long uploadId,
            String sourceType,
            Provenance provenance,
            Instant eventTime,
            EventCategory eventCategory,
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
            Outcome outcome,
            Severity severity,
            String region,
            String resource,
            String errorCode,
            Instant ingestedAt
    ) {
        public static CloudLogDto from(CloudLog log) {
            return new CloudLogDto(
                    log.getId(),
                    log.getUploadId(),
                    log.getSourceType(),
                    log.getProvenance(),
                    log.getEventTime(),
                    log.getEventCategory(),
                    log.getEventName(),
                    log.getEventSource(),
                    log.getActor(),
                    log.getActorType(),
                    log.getSourceIp(),
                    log.getDestIp(),
                    log.getSourcePort(),
                    log.getDestPort(),
                    log.getProtocol(),
                    log.getBytes(),
                    log.getPackets(),
                    log.getAction(),
                    log.getOutcome(),
                    log.getSeverity(),
                    log.getRegion(),
                    log.getResource(),
                    log.getErrorCode(),
                    log.getIngestedAt()
            );
        }
    }

    public record CloudLogDetailDto(
            Long id,
            Long uploadId,
            String sourceType,
            Provenance provenance,
            Instant eventTime,
            EventCategory eventCategory,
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
            Outcome outcome,
            Severity severity,
            String region,
            String resource,
            String errorCode,
            String rawJson,
            String dedupeHash,
            Instant ingestedAt
    ) {
        public static CloudLogDetailDto from(CloudLog log) {
            return new CloudLogDetailDto(
                    log.getId(),
                    log.getUploadId(),
                    log.getSourceType(),
                    log.getProvenance(),
                    log.getEventTime(),
                    log.getEventCategory(),
                    log.getEventName(),
                    log.getEventSource(),
                    log.getActor(),
                    log.getActorType(),
                    log.getSourceIp(),
                    log.getDestIp(),
                    log.getSourcePort(),
                    log.getDestPort(),
                    log.getProtocol(),
                    log.getBytes(),
                    log.getPackets(),
                    log.getAction(),
                    log.getOutcome(),
                    log.getSeverity(),
                    log.getRegion(),
                    log.getResource(),
                    log.getErrorCode(),
                    log.getRawJson(),
                    log.getDedupeHash(),
                    log.getIngestedAt()
            );
        }
    }

    public record UploadResponse(
            Long uploadId,
            int accepted,
            int rejected,
            int duplicates,
            List<String> errors,
            String provenance
    ) {}
}
