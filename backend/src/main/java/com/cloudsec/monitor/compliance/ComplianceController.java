package com.cloudsec.monitor.compliance;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/compliance")
public class ComplianceController {

    private final ComplianceService complianceService;

    public ComplianceController(ComplianceService complianceService) {
        this.complianceService = complianceService;
    }

    @GetMapping("/controls")
    public ResponseEntity<Map<String, List<NistControl>>> getControls() {
        return ResponseEntity.ok(complianceService.getControlsGroupedByFunction());
    }

    @PutMapping("/controls/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<NistControl> updateControl(
            @PathVariable Long id,
            @RequestBody ComplianceService.UpdateControlRequest req,
            Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(complianceService.updateControl(id, req, username));
    }

    @GetMapping("/summary")
    public ResponseEntity<ComplianceService.ComplianceSummary> getSummary() {
        return ResponseEntity.ok(complianceService.getSummary());
    }
}
