package com.cloudsec.monitor.findings;

import org.springframework.data.domain.Page;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/findings")
public class FindingController {

    private final FindingService findingService;

    public FindingController(FindingService findingService) {
        this.findingService = findingService;
    }

    /**
     * GET /api/findings
     * Filters: category, severity, ruleId, entity, active, provenance, from, to, q (title search)
     * Pagination: page (0-based), size (max 200), sort (field or -field for desc)
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> getFindings(
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String severity,
            @RequestParam(required = false) String ruleId,
            @RequestParam(required = false) String entity,
            @RequestParam(required = false) Boolean active,
            @RequestParam(required = false) String provenance,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(required = false) String sort
    ) {
        Page<Finding> result = findingService.getFindings(
                category, severity, ruleId, entity, active, provenance, from, to, q, page, size, sort);

        return ResponseEntity.ok(Map.of(
                "content", result.getContent(),
                "page", result.getNumber(),
                "size", result.getSize(),
                "totalElements", result.getTotalElements(),
                "totalPages", result.getTotalPages()
        ));
    }

    /**
     * GET /api/findings/{id}  — full finding detail including evidenceJson
     */
    @GetMapping("/{id}")
    public ResponseEntity<Finding> getFindingById(@PathVariable Long id) {
        return ResponseEntity.ok(findingService.getFindingById(id));
    }
}
