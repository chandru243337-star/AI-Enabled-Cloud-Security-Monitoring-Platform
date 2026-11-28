package com.cloudsec.monitor.detection;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface DetectionRuleRepository extends JpaRepository<DetectionRule, String> {
    List<DetectionRule> findByEnabledTrue();
    List<DetectionRule> findByCategory(String category);
}
