package com.cloudsec.monitor.reports;

import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.audit.AuditRepository;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.IncidentStatus;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.compliance.ComplianceService;
import com.cloudsec.monitor.config.AppConfig.AppProperties;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.logs.CloudLogRepository;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final FindingRepository findingRepository;
    private final AuditRepository auditRepository;

    public ReportController(FindingRepository findingRepository, AuditRepository auditRepository) {
        this.findingRepository = findingRepository;
        this.auditRepository = auditRepository;
    }

    @GetMapping("/findings.csv")
    public ResponseEntity<byte[]> exportFindingsCsv() {
        List<Finding> all = findingRepository.findAll();
        List<String> headers = List.of("ID", "RuleId", "Category", "Severity", "Title", "EntityKey", "Active", "Provenance");
        List<List<String>> rows = all.stream().map(f -> List.of(
                f.getId() != null ? String.valueOf(f.getId()) : "",
                f.getRuleId() != null ? f.getRuleId() : "",
                f.getCategory() != null ? f.getCategory() : "",
                f.getSeverity() != null ? f.getSeverity().name() : "",
                f.getTitle() != null ? f.getTitle() : "",
                f.getEntityKey() != null ? f.getEntityKey() : "",
                String.valueOf(f.isActive()),
                f.getProvenance() != null ? f.getProvenance().name() : "SAMPLE"
        )).toList();

        byte[] csv = CsvExporter.toCsv(headers, rows).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"findings.csv\"")
                .contentType(MediaType.parseMediaType("text/csv; charset=utf-8"))
                .body(csv);
    }

    @GetMapping("/audit")
    public ResponseEntity<?> getAuditLogs() {
        return ResponseEntity.ok(auditRepository.findAll());
    }

    /**
     * RFC-4180 CSV exporter with spreadsheet formula-injection protection.
     */
    public static final class CsvExporter {
        private CsvExporter() {}

        public static String escapeCell(String raw) {
            if (raw == null) return "";
            String s = raw;
            if (!s.isEmpty()) {
                char first = s.charAt(0);
                if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                    s = "'" + s;
                }
            }
            if (s.matches("(?s).*[\\n\\r][=+\\-@\\t\\r].*")) {
                s = "'" + s;
            }
            boolean needsQuotes = s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r");
            if (needsQuotes) {
                return "\"" + s.replace("\"", "\"\"") + "\"";
            }
            return s;
        }

        public static String toCsv(List<String> headers, List<List<String>> rows) {
            StringBuilder sb = new StringBuilder();
            sb.append(String.join(",", headers.stream().map(CsvExporter::escapeCell).toList())).append("\r\n");
            for (List<String> row : rows) {
                sb.append(String.join(",", row.stream().map(CsvExporter::escapeCell).toList())).append("\r\n");
            }
            return sb.toString();
        }
    }

    @RestController
    @RequestMapping("/api/dashboard")
    public static class DashboardController {

        private final CloudLogRepository logRepository;
        private final FindingRepository findingRepository;
        private final AlertRepository alertRepository;
        private final IncidentRepository incidentRepository;
        private final ComplianceService complianceService;

        public DashboardController(CloudLogRepository logRepository,
                                   FindingRepository findingRepository,
                                   AlertRepository alertRepository,
                                   IncidentRepository incidentRepository,
                                   ComplianceService complianceService) {
            this.logRepository = logRepository;
            this.findingRepository = findingRepository;
            this.alertRepository = alertRepository;
            this.incidentRepository = incidentRepository;
            this.complianceService = complianceService;
        }

        @GetMapping("/summary")
        public ResponseEntity<Map<String, Object>> getSummary() {
            long totalLogs = logRepository.count();
            long activeFindings = findingRepository.countByActiveTrue();
            List<Finding> activeFindingsList = findingRepository.findAllByActiveTrue();
            Map<String, Long> findingsBySeverity = new LinkedHashMap<>();
            for (Severity s : Severity.values()) {
                long c = activeFindingsList.stream().filter(f -> f.getSeverity() == s).count();
                findingsBySeverity.put(s.name(), c);
            }

            long openAlerts = alertRepository.countByStatusNotIn(
                    List.of(AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE));
            long openIncidents = incidentRepository.countByStatusNot(IncidentStatus.CLOSED);
            ComplianceService.ComplianceSummary comp = complianceService.getSummary();

            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("totalLogs", totalLogs);
            resp.put("activeFindings", activeFindings);
            resp.put("findingsBySeverity", findingsBySeverity);
            resp.put("openAlerts", openAlerts);
            resp.put("openIncidents", openIncidents);
            resp.put("compliancePercent", comp.completionPercent());
            resp.put("provenance", "SAMPLE");
            return ResponseEntity.ok(resp);
        }
    }

    @RestController
    @RequestMapping("/api/health")
    public static class HealthController {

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
}
