package com.cloudsec.monitor.alerts;

import com.cloudsec.monitor.common.AlertStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.List;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    public ResponseEntity<List<Alert>> getAlerts(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String provenance,
            @RequestParam(required = false) String q
    ) {
        return ResponseEntity.ok(alertService.getAlerts(status, severity, provenance, q));
    }

    @GetMapping("/{id}")
    public ResponseEntity<Alert> getAlertById(@PathVariable Long id) {
        return ResponseEntity.ok(alertService.getAlertById(id));
    }

    @PatchMapping("/{id}/status")
    public ResponseEntity<Alert> updateStatus(
            @PathVariable Long id,
            @RequestBody StatusUpdateRequest req,
            Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(alertService.updateStatus(id, req.status(), req.comment(), username));
    }

    public record StatusUpdateRequest(AlertStatus status, String comment) {}
}
