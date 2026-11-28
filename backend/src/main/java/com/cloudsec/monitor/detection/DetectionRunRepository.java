package com.cloudsec.monitor.detection;

import org.springframework.data.jpa.repository.JpaRepository;

public interface DetectionRunRepository extends JpaRepository<DetectionRun, Long> {
}
