package com.cloudsec.monitor.incidents;

import com.cloudsec.monitor.common.DomainEnums.IncidentStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface IncidentRepository extends JpaRepository<Incident, Long>, JpaSpecificationExecutor<Incident> {
    long countByStatusNot(IncidentStatus status);
}
