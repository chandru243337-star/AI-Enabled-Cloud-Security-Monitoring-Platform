package com.cloudsec.monitor.incidents;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface IncidentTimelineRepository extends JpaRepository<IncidentTimelineEntry, Long> {
    List<IncidentTimelineEntry> findByIncidentIdOrderByCreatedAtAsc(Long incidentId);
}
