package com.cloudsec.monitor.detection;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.List;

@RestController
@RequestMapping("/api/detections")
public class DetectionController {

    private final DetectionRunService detectionRunService;

    public DetectionController(DetectionRunService detectionRunService) {
        this.detectionRunService = detectionRunService;
    }

    @PostMapping("/run")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<DetectionRun> runDetection(
            @RequestBody(required = false) DetectionRunService.RunRequest req,
            Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(detectionRunService.runDetection(req, username));
    }

    @GetMapping("/rules")
    public ResponseEntity<List<DetectionRule>> getRules() {
        return ResponseEntity.ok(detectionRunService.getAllRules());
    }

    @PutMapping("/rules/{ruleId}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<DetectionRule> updateRule(
            @PathVariable String ruleId,
            @RequestBody DetectionRunService.UpdateRuleRequest req,
            Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(detectionRunService.updateRule(ruleId, req, username));
    }

    @GetMapping("/runs")
    public ResponseEntity<List<DetectionRun>> getRuns() {
        return ResponseEntity.ok(detectionRunService.getAllRuns());
    }
}
