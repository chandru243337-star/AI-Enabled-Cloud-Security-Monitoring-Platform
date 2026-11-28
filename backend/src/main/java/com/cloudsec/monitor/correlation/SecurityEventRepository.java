package com.cloudsec.monitor.correlation;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {
    Optional<SecurityEvent> findByDedupeKey(String dedupeKey);
    boolean existsByDedupeKey(String dedupeKey);
}
