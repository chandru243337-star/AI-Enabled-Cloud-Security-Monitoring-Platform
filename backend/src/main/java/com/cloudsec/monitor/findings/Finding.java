package com.cloudsec.monitor.findings;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "findings", uniqueConstraints = {
    @UniqueConstraint(name = "uk_finding_dedupe", columnNames = "dedupe_key")
})
public class Finding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 20)
    private String category;

    @Column(name = "rule_id", nullable = false, length = 50)
    private String ruleId;

    @Column(nullable = false, length = 500)
    private String title;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    @Column(name = "entity_type", length = 50)
    private String entityType;

    @Column(name = "entity_key", length = 500)
    private String entityKey;

    @Column(name = "related_keys", length = 1000)
    private String relatedKeys;

    @Column(name = "first_seen", nullable = false)
    private Instant firstSeen;

    @Column(name = "last_seen", nullable = false)
    private Instant lastSeen;

    @Column(name = "observed_value", length = 500)
    private String observedValue;

    @Column(name = "threshold_value", length = 200)
    private String thresholdValue;

    @Lob
    @Column(name = "evidence_json", columnDefinition = "LONGTEXT")
    private String evidenceJson;

    @Column(length = 2000)
    private String explanation;

    @Column(name = "recommended_action", length = 2000)
    private String recommendedAction;

    @Column(name = "resource_type", length = 100)
    private String resourceType;

    @Column(name = "resource_name", length = 255)
    private String resourceName;

    @Column(nullable = false)
    private boolean active = true;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Provenance provenance;

    @Column(name = "dedupe_key", nullable = false, length = 500)
    private String dedupeKey;

    @Column(name = "security_event_id")
    private Long securityEventId;

    @Column(name = "detection_run_id")
    private Long detectionRunId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public Finding() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getEntityType() { return entityType; }
    public void setEntityType(String entityType) { this.entityType = entityType; }
    public String getEntityKey() { return entityKey; }
    public void setEntityKey(String entityKey) { this.entityKey = entityKey; }
    public String getRelatedKeys() { return relatedKeys; }
    public void setRelatedKeys(String relatedKeys) { this.relatedKeys = relatedKeys; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public String getObservedValue() { return observedValue; }
    public void setObservedValue(String observedValue) { this.observedValue = observedValue; }
    public String getThresholdValue() { return thresholdValue; }
    public void setThresholdValue(String thresholdValue) { this.thresholdValue = thresholdValue; }
    public String getEvidenceJson() { return evidenceJson; }
    public void setEvidenceJson(String evidenceJson) { this.evidenceJson = evidenceJson; }
    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }
    public String getRecommendedAction() { return recommendedAction; }
    public void setRecommendedAction(String recommendedAction) { this.recommendedAction = recommendedAction; }
    public String getResourceType() { return resourceType; }
    public void setResourceType(String resourceType) { this.resourceType = resourceType; }
    public String getResourceName() { return resourceName; }
    public void setResourceName(String resourceName) { this.resourceName = resourceName; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public Provenance getProvenance() { return provenance; }
    public void setProvenance(Provenance provenance) { this.provenance = provenance; }
    public String getDedupeKey() { return dedupeKey; }
    public void setDedupeKey(String dedupeKey) { this.dedupeKey = dedupeKey; }
    public Long getSecurityEventId() { return securityEventId; }
    public void setSecurityEventId(Long securityEventId) { this.securityEventId = securityEventId; }
    public Long getDetectionRunId() { return detectionRunId; }
    public void setDetectionRunId(Long detectionRunId) { this.detectionRunId = detectionRunId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
