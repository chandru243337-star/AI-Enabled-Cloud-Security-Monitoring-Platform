package com.cloudsec.monitor.audit;

import com.cloudsec.monitor.common.CommonUtils.SafeText;
import jakarta.persistence.*;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Entity
@Table(name = "audit_log", indexes = {
    @Index(name = "idx_audit_actor", columnList = "actor"),
    @Index(name = "idx_audit_created_at", columnList = "created_at")
})
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String actor;

    @Column(nullable = false, length = 100)
    private String action;

    @Column(name = "entity_type", length = 100)
    private String entityType;

    @Column(name = "entity_id")
    private Long entityId;

    @Column(length = 500)
    private String details;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public AuditLog() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getEntityType() { return entityType; }
    public void setEntityType(String entityType) { this.entityType = entityType; }

    public Long getEntityId() { return entityId; }
    public void setEntityId(Long entityId) { this.entityId = entityId; }

    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    @Service
    public static class AuditService {

        private final AuditRepository auditRepository;

        public AuditService(AuditRepository auditRepository) {
            this.auditRepository = auditRepository;
        }

        public void record(String actor, String action, String entityType, Long entityId, String details) {
            AuditLog entry = new AuditLog();
            entry.setActor(SafeText.truncate(actor, 100));
            entry.setAction(action);
            entry.setEntityType(entityType);
            entry.setEntityId(entityId);
            if (details != null) {
                entry.setDetails(SafeText.truncate(details, 500));
            }
            entry.setCreatedAt(Instant.now());
            auditRepository.save(entry);
        }

        public void record(String actor, String action, String details) {
            record(actor, action, null, null, details);
        }
    }
}
