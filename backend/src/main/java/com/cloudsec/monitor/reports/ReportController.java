package com.cloudsec.monitor.reports;

import com.cloudsec.monitor.audit.AuditLogRepository;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final FindingRepository findingRepository;
    private final AuditLogRepository auditLogRepository;

    public ReportController(FindingRepository findingRepository, AuditLogRepository auditLogRepository) {
        this.findingRepository = findingRepository;
        this.auditLogRepository = auditLogRepository;
    }

    @GetMapping("/findings.csv")
    public ResponseEntity<byte[]> exportFindingsCsv() {
        List<Finding> all = findingRepository.findAll();
        List<String> headers = List.of("ID", "RuleId", "Category", "Severity", "Title", "EntityKey", "Active", "Provenance");
        List<List<String>> rows = all.stream().map(f -> List.of(
                String.valueOf(f.getId()),
                f.getRuleId(),
                f.getCategory(),
                f.getSeverity().name(),
                f.getTitle(),
                f.getEntityKey() != null ? f.getEntityKey() : "",
                String.valueOf(f.isActive()),
                f.getProvenance().name()
        )).toList();

        byte[] csv = CsvExporter.toCsv(headers, rows).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"findings.csv\"")
                .contentType(MediaType.parseMediaType("text/csv; charset=utf-8"))
                .body(csv);
    }

    @GetMapping("/audit")
    public ResponseEntity<?> getAuditLogs() {
        return ResponseEntity.ok(auditLogRepository.findAll());
    }
}
