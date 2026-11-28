package com.cloudsec.monitor.health;

import com.cloudsec.monitor.config.AppProperties;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/health")
public class HealthController {

    private final AppProperties appProperties;
    private final DataSource dataSource;

    public HealthController(AppProperties appProperties, DataSource dataSource) {
        this.appProperties = appProperties;
        this.dataSource = dataSource;
    }

    @GetMapping
    public ResponseEntity<Map<String, Object>> getHealth() {
        String dbStatus = checkDatabaseHealth();
        Map<String, Object> body = Map.of(
                "status", "UP",
                "app", appProperties.name() != null ? appProperties.name() : "Cloud Security Monitor",
                "version", appProperties.version() != null ? appProperties.version() : "1.0.0",
                "time", Instant.now().toString(),
                "database", dbStatus
        );
        return ResponseEntity.ok(body);
    }

    private String checkDatabaseHealth() {
        if (dataSource == null) {
            return "DOWN";
        }
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement()) {
            stmt.execute("SELECT 1");
            return "UP";
        } catch (Exception e) {
            return "DOWN";
        }
    }
}
