package com.cloudsec.monitor.findings;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import java.util.Optional;

public interface FindingRepository extends JpaRepository<Finding, Long>, JpaSpecificationExecutor<Finding> {
    Optional<Finding> findByDedupeKey(String dedupeKey);
    boolean existsByDedupeKey(String dedupeKey);
}
