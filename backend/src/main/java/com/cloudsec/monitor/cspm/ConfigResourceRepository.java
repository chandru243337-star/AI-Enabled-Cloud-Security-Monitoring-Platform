package com.cloudsec.monitor.cspm;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface ConfigResourceRepository extends JpaRepository<ConfigResource, Long> {
    Optional<ConfigResource> findByResourceIdAndProvenance(String resourceId, com.cloudsec.monitor.common.Provenance provenance);
}
