package com.cloudsec.monitor.alerts;

import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import java.util.List;
import java.util.Optional;

public interface AlertRepository extends JpaRepository<Alert, Long>, JpaSpecificationExecutor<Alert> {
    Optional<Alert> findBySecurityEventId(Long securityEventId);
    boolean existsBySecurityEventId(Long securityEventId);
    long countByStatusNotIn(List<AlertStatus> statuses);
}
