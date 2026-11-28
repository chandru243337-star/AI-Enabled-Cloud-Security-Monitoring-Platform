package com.cloudsec.monitor.dashboard;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.common.AlertStatus;
import com.cloudsec.monitor.common.IncidentStatus;
import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.compliance.ComplianceService;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.logs.CloudLogRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/dashboard")
public class DashboardController {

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
        List<Finding> activeFindings = findingRepository.findAll().stream().filter(Finding::isActive).toList();
        Map<String, Long> findingsBySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            long c = activeFindings.stream().filter(f -> f.getSeverity() == s).count();
            findingsBySeverity.put(s.name(), c);
        }

        long openAlerts = alertRepository.findAll().stream()
                .filter(a -> a.getStatus() != AlertStatus.RESOLVED && a.getStatus() != AlertStatus.FALSE_POSITIVE)
                .count();
        long openIncidents = incidentRepository.findAll().stream()
                .filter(i -> i.getStatus() != IncidentStatus.CLOSED)
                .count();
        ComplianceService.ComplianceSummary comp = complianceService.getSummary();

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("totalLogs", totalLogs);
        resp.put("activeFindings", activeFindings.size());
        resp.put("findingsBySeverity", findingsBySeverity);
        resp.put("openAlerts", openAlerts);
        resp.put("openIncidents", openIncidents);
        resp.put("compliancePercent", comp.completionPercent());
        resp.put("provenance", "SAMPLE");
        return ResponseEntity.ok(resp);
    }
}
