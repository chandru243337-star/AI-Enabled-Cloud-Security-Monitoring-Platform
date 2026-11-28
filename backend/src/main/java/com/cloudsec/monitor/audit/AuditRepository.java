package com.cloudsec.monitor.audit;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

public interface AuditRepository extends JpaRepository<AuditLog, Long> {
    Page<AuditLog> findByActor(String actor, Pageable pageable);
    Page<AuditLog> findByEntityTypeAndEntityId(String entityType, Long entityId, Pageable pageable);
}
