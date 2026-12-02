package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.common.DomainEnums.EventCategory;
import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "cloud_logs", indexes = {
    @Index(name = "idx_cl_event_time", columnList = "event_time"),
    @Index(name = "idx_cl_source_ip", columnList = "source_ip"),
    @Index(name = "idx_cl_actor", columnList = "actor"),
    @Index(name = "idx_cl_event_category", columnList = "event_category"),
    @Index(name = "idx_cl_upload_id", columnList = "upload_id"),
    @Index(name = "idx_cl_source_type_time", columnList = "source_type, event_time")
}, uniqueConstraints = {
    @UniqueConstraint(name = "uk_cloud_log_dedupe", columnNames = "dedupe_hash")
})
public class CloudLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "upload_id")
    private Long uploadId;

    @Column(name = "source_type", nullable = false, length = 20)
    private String sourceType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Provenance provenance;

    @Column(name = "event_time", nullable = false)
    private Instant eventTime;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_category", nullable = false, length = 20)
    private EventCategory eventCategory;

    @Column(name = "event_name", length = 200)
    private String eventName;

    @Column(name = "event_source", length = 200)
    private String eventSource;

    @Column(length = 200)
    private String actor;

    @Column(name = "actor_type", length = 50)
    private String actorType;

    @Column(name = "source_ip", length = 45)
    private String sourceIp;

    @Column(name = "dest_ip", length = 45)
    private String destIp;

    @Column(name = "source_port")
    private Integer sourcePort;

    @Column(name = "dest_port")
    private Integer destPort;

    @Column(length = 20)
    private String protocol;

    private Long bytes;

    private Long packets;

    @Column(length = 20)
    private String action;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Outcome outcome = Outcome.UNKNOWN;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity = Severity.INFO;

    @Column(length = 50)
    private String region;

    @Column(length = 500)
    private String resource;

    @Column(name = "error_code", length = 100)
    private String errorCode;

    @Lob
    @Column(name = "raw_json", columnDefinition = "LONGTEXT")
    private String rawJson;

    @Column(name = "dedupe_hash", nullable = false, length = 64)
    private String dedupeHash;

    @Column(name = "ingested_at", nullable = false)
    private Instant ingestedAt;

    public CloudLog() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Long getUploadId() { return uploadId; }
    public void setUploadId(Long uploadId) { this.uploadId = uploadId; }
    public String getSourceType() { return sourceType; }
    public void setSourceType(String sourceType) { this.sourceType = sourceType; }
    public Provenance getProvenance() { return provenance; }
    public void setProvenance(Provenance provenance) { this.provenance = provenance; }
    public Instant getEventTime() { return eventTime; }
    public void setEventTime(Instant eventTime) { this.eventTime = eventTime; }
    public EventCategory getEventCategory() { return eventCategory; }
    public void setEventCategory(EventCategory eventCategory) { this.eventCategory = eventCategory; }
    public String getEventName() { return eventName; }
    public void setEventName(String eventName) { this.eventName = eventName; }
    public String getEventSource() { return eventSource; }
    public void setEventSource(String eventSource) { this.eventSource = eventSource; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public String getActorType() { return actorType; }
    public void setActorType(String actorType) { this.actorType = actorType; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }
    public Integer getSourcePort() { return sourcePort; }
    public void setSourcePort(Integer sourcePort) { this.sourcePort = sourcePort; }
    public Integer getDestPort() { return destPort; }
    public void setDestPort(Integer destPort) { this.destPort = destPort; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public Long getBytes() { return bytes; }
    public void setBytes(Long bytes) { this.bytes = bytes; }
    public Long getPackets() { return packets; }
    public void setPackets(Long packets) { this.packets = packets; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public Outcome getOutcome() { return outcome; }
    public void setOutcome(Outcome outcome) { this.outcome = outcome; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getRegion() { return region; }
    public void setRegion(String region) { this.region = region; }
    public String getResource() { return resource; }
    public void setResource(String resource) { this.resource = resource; }
    public String getErrorCode() { return errorCode; }
    public void setErrorCode(String errorCode) { this.errorCode = errorCode; }
    public String getRawJson() { return rawJson; }
    public void setRawJson(String rawJson) { this.rawJson = rawJson; }
    public String getDedupeHash() { return dedupeHash; }
    public void setDedupeHash(String dedupeHash) { this.dedupeHash = dedupeHash; }
    public Instant getIngestedAt() { return ingestedAt; }
    public void setIngestedAt(Instant ingestedAt) { this.ingestedAt = ingestedAt; }
}
