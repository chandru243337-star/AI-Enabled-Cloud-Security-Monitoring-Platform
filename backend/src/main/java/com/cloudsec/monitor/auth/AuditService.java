package com.cloudsec.monitor.auth;

import com.cloudsec.monitor.audit.AuditLog;
import com.cloudsec.monitor.audit.AuditRepository;
import com.cloudsec.monitor.common.SafeText;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Service
public class AuditService {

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
