package com.cloudsec.monitor.compliance;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.InputStream;
import java.math.BigDecimal;
import java.security.Principal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.*;

@Service
public class ComplianceService {

    private static final Set<String> VALID_STATUSES = Set.of(
            "NOT_ASSESSED", "NOT_IMPLEMENTED", "PARTIAL", "IMPLEMENTED"
    );
    private static final List<String> FUNCTION_ORDER = List.of("GV", "ID", "PR", "DE", "RS", "RC");

    private final NistControlRepository repository;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public ComplianceService(NistControlRepository repository,
                             AuditService auditService,
                             ObjectMapper objectMapper) {
        this.repository = repository;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    @Transactional
    public void seedIfEmpty() {
        if (repository.count() > 0) {
            return;
        }
        try (InputStream is = new ClassPathResource("seed/nist-csf-2.0-checklist.json").getInputStream()) {
            List<SeedRow> rows = objectMapper.readValue(is, new TypeReference<>() {});
            for (SeedRow row : rows) {
                NistControl c = new NistControl();
                c.setFunctionCode(row.functionCode());
                c.setFunctionName(row.functionName());
                c.setCode(row.code());
                c.setCategoryName(row.categoryName());
                c.setDescription(row.description());
                c.setRecommendedAction(row.recommendedAction());
                c.setStatus(row.status() != null ? row.status() : "NOT_ASSESSED");
                repository.save(c);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Failed to seed NIST CSF 2.0 checklist", e);
        }
    }

    @Transactional(readOnly = true)
    public Map<String, List<NistControl>> getControlsGroupedByFunction() {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        Map<String, List<NistControl>> grouped = new LinkedHashMap<>();
        for (String fn : FUNCTION_ORDER) {
            grouped.put(fn, new ArrayList<>());
        }
        for (NistControl c : all) {
            grouped.computeIfAbsent(c.getFunctionCode(), k -> new ArrayList<>()).add(c);
        }
        return grouped;
    }

    @Transactional
    public NistControl updateControl(Long id, UpdateControlRequest req, String username) {
        NistControl control = repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Control not found"));

        if (req.status() == null || !VALID_STATUSES.contains(req.status())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Invalid status. Must be one of: NOT_ASSESSED, NOT_IMPLEMENTED, PARTIAL, IMPLEMENTED");
        }
        if (req.evidence() != null && req.evidence().length() > 1000) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Evidence must be <= 1000 characters");
        }
        if (req.notes() != null && req.notes().length() > 1000) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Notes must be <= 1000 characters");
        }

        control.setStatus(req.status());
        if (req.evidence() != null) {
            control.setEvidence(SafeText.sanitise(req.evidence()));
        }
        if (req.notes() != null) {
            control.setNotes(SafeText.sanitise(req.notes()));
        }
        control.setUpdatedAt(Instant.now());
        control.setUpdatedBy(username != null ? username : "system");

        NistControl saved = repository.save(control);
        auditService.record(control.getUpdatedBy(), "NIST_UPDATE", "nist_control", saved.getId(),
                "Updated " + saved.getCode() + " to " + saved.getStatus());
        return saved;
    }

    @Transactional(readOnly = true)
    public ComplianceSummary getSummary() {
        List<NistControl> all = repository.findAllByOrderByFunctionCodeAscCodeAsc();
        int total = all.size();
        double totalScore = 0.0;
        int implemented = 0;
        int partial = 0;
        int notImplemented = 0;
        int notAssessed = 0;

        Map<String, List<NistControl>> byFn = new LinkedHashMap<>();
        for (String fn : FUNCTION_ORDER) {
            byFn.put(fn, new ArrayList<>());
        }

        List<NistControl> gaps = new ArrayList<>();

        for (NistControl c : all) {
            byFn.computeIfAbsent(c.getFunctionCode(), k -> new ArrayList<>()).add(c);
            double s = scoreFor(c.getStatus());
            totalScore += s;
            switch (c.getStatus()) {
                case "IMPLEMENTED" -> implemented++;
                case "PARTIAL" -> partial++;
                case "NOT_IMPLEMENTED" -> notImplemented++;
                default -> notAssessed++;
            }
            if (!"IMPLEMENTED".equals(c.getStatus())) {
                gaps.add(c);
            }
        }

        gaps.sort(Comparator.comparingInt((NistControl c) -> {
            int idx = FUNCTION_ORDER.indexOf(c.getFunctionCode());
            return idx >= 0 ? idx : 99;
        }).thenComparing(NistControl::getStatus).thenComparing(NistControl::getCode));

        List<FunctionScore> functionScores = new ArrayList<>();
        for (Map.Entry<String, List<NistControl>> entry : byFn.entrySet()) {
            List<NistControl> list = entry.getValue();
            if (list.isEmpty()) continue;
            double fnSum = list.stream().mapToDouble(c -> scoreFor(c.getStatus())).sum();
            double pct = round1((fnSum / list.size()) * 100.0);
            functionScores.add(new FunctionScore(entry.getKey(), list.get(0).getFunctionName(), list.size(), pct));
        }

        double overallPct = total == 0 ? 0.0 : round1((totalScore / total) * 100.0);

        return new ComplianceSummary(
                total, implemented, partial, notImplemented, notAssessed,
                overallPct, functionScores, gaps
        );
    }

    private static double scoreFor(String status) {
        if ("IMPLEMENTED".equals(status)) return 1.0;
        if ("PARTIAL".equals(status)) return 0.5;
        return 0.0;
    }

    private static double round1(double val) {
        return BigDecimal.valueOf(val).setScale(1, RoundingMode.HALF_UP).doubleValue();
    }

    public record SeedRow(
            String functionCode,
            String functionName,
            String code,
            String categoryName,
            String description,
            String recommendedAction,
            String status
    ) {}

    public record UpdateControlRequest(String status, String evidence, String notes) {}

    public record FunctionScore(String functionCode, String functionName, int totalControls, double completionPercent) {}

    public record ComplianceSummary(
            int totalControls,
            int implemented,
            int partial,
            int notImplemented,
            int notAssessed,
            double completionPercent,
            List<FunctionScore> byFunction,
            List<NistControl> gaps
    ) {}

    @RestController
    @RequestMapping("/api/compliance")
    public static class ComplianceController {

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
                @RequestBody UpdateControlRequest req,
                Principal principal) {
            String username = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(complianceService.updateControl(id, req, username));
        }

        @GetMapping("/summary")
        public ResponseEntity<ComplianceSummary> getSummary() {
            return ResponseEntity.ok(complianceService.getSummary());
        }
    }
}
