package com.cloudsec.monitor.cspm;

import com.cloudsec.monitor.findings.Finding;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.security.Principal;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/cspm")
public class CspmController {

    private final CspmService cspmService;

    public CspmController(CspmService cspmService) {
        this.cspmService = cspmService;
    }

    @PostMapping(value = "/resources/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> uploadResources(
            @RequestParam("file") MultipartFile file,
            Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(cspmService.uploadResources(file, username));
    }

    @GetMapping("/resources")
    public ResponseEntity<List<ConfigResource>> getResources() {
        return ResponseEntity.ok(cspmService.getResources());
    }

    @PostMapping("/scan")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<CspmService.ScanSummary> runScan(Principal principal) {
        String username = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(cspmService.runScan(username));
    }

    @GetMapping("/findings")
    public ResponseEntity<List<Finding>> getCspmFindings(
            @RequestParam(required = false) Boolean active) {
        return ResponseEntity.ok(cspmService.getCspmFindings(active));
    }
}
