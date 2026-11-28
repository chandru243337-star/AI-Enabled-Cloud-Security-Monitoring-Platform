package com.cloudsec.monitor.compliance;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface NistControlRepository extends JpaRepository<NistControl, Long> {
    Optional<NistControl> findByCode(String code);
    boolean existsByCode(String code);
}
