package com.cloudsec.monitor.detection;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface DetectionRunRepository extends JpaRepository<DetectionRun, Long> {
    List<DetectionRun> findAllByOrderByStartedAtDesc();
}
