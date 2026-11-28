package com.cloudsec.monitor.alerts;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import java.util.Optional;

public interface AlertRepository extends JpaRepository<Alert, Long>, JpaSpecificationExecutor<Alert> {
    Optional<Alert> findBySecurityEventId(Long securityEventId);
    boolean existsBySecurityEventId(Long securityEventId);
}
