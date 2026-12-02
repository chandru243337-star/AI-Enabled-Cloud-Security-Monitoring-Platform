package com.cloudsec.monitor.cspm;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface ConfigResourceRepository extends JpaRepository<ConfigResource, Long> {
    Optional<ConfigResource> findByResourceIdAndProvenance(String resourceId, Provenance provenance);
}
