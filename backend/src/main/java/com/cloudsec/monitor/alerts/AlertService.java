package com.cloudsec.monitor.alerts;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.correlation.SecurityEvent;
import com.cloudsec.monitor.correlation.SecurityEventRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;

import java.time.Instant;
import java.util.*;

@Service
public class AlertService {

    private static final Map<AlertStatus, Set<AlertStatus>> ALLOWED_TRANSITIONS = Map.of(
            AlertStatus.NEW, Set.of(AlertStatus.ACKNOWLEDGED, AlertStatus.IN_PROGRESS, AlertStatus.FALSE_POSITIVE),
            AlertStatus.ACKNOWLEDGED, Set.of(AlertStatus.IN_PROGRESS, AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE),
            AlertStatus.IN_PROGRESS, Set.of(AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE),
            AlertStatus.RESOLVED, Set.of(AlertStatus.IN_PROGRESS),
            AlertStatus.FALSE_POSITIVE, Set.of(AlertStatus.NEW)
    );

    private final AlertRepository alertRepository;
    private final SecurityEventRepository eventRepository;
    private final AuditService auditService;
    private final Severity minSeverity;

    public AlertService(AlertRepository alertRepository,
                        SecurityEventRepository eventRepository,
                        AuditService auditService,
                        @Value("${app.alerts.min-severity:LOW}") String minSeverityStr) {
        this.alertRepository = alertRepository;
        this.eventRepository = eventRepository;
        this.auditService = auditService;
        Severity parsed;
        try {
            parsed = Severity.valueOf(minSeverityStr.toUpperCase());
        } catch (IllegalArgumentException e) {
            parsed = Severity.LOW;
        }
        this.minSeverity = parsed;
    }

    @Transactional
    public int generateAlertsFromEvents() {
        List<SecurityEvent> events = eventRepository.findAll();
        int created = 0;
        for (SecurityEvent ev : events) {
            if (ev.getSeverity().ordinal() < minSeverity.ordinal()) continue;

            Optional<Alert> existingOpt = alertRepository.findBySecurityEventId(ev.getId());
            if (existingOpt.isPresent()) {
                Alert existing = existingOpt.get();
                if (ev.getSeverity().ordinal() > existing.getSeverity().ordinal()) {
                    Severity old = existing.getSeverity();
                    existing.setSeverity(ev.getSeverity());
                    String note = "\n[Escalated from " + old + " to " + ev.getSeverity() + " at " + Instant.now() + "]";
                    existing.setDescription((existing.getDescription() != null ? existing.getDescription() : "") + note);
                    existing.setUpdatedAt(Instant.now());
                    alertRepository.save(existing);
                }
            } else {
                Alert a = new Alert();
                a.setSecurityEventId(ev.getId());
                a.setTitle(ev.getTitle());
                a.setDescription(String.format("Event on %s (%d findings, rules: %s)",
                        ev.getEntityKey(), ev.getFindingCount(), ev.getRuleIdsCsv()));
                a.setSeverity(ev.getSeverity());
                a.setStatus(AlertStatus.NEW);
                a.setProvenance(ev.getProvenance() != null ? ev.getProvenance() : Provenance.SAMPLE);
                Instant now = Instant.now();
                a.setCreatedAt(now);
                a.setUpdatedAt(now);
                alertRepository.save(a);
                created++;
            }
        }
        return created;
    }

    @Transactional(readOnly = true)
    public List<Alert> getAlerts(String status, String severity, String provenance, String q) {
        Specification<Alert> spec = Specification.where((root, query, cb) -> cb.conjunction());
        if (status != null && !status.isBlank()) {
            try {
                AlertStatus st = AlertStatus.valueOf(status.toUpperCase());
                spec = spec.and((r, qry, cb) -> cb.equal(r.get("status"), st));
            } catch (IllegalArgumentException e) {
                return List.of();
            }
        }
        if (severity != null && !severity.isBlank()) {
            try {
                Severity sv = Severity.valueOf(severity.toUpperCase());
                spec = spec.and((r, qry, cb) -> cb.equal(r.get("severity"), sv));
            } catch (IllegalArgumentException e) {
                return List.of();
            }
        }
        if (provenance != null && !provenance.isBlank()) {
            try {
                Provenance p = Provenance.valueOf(provenance.toUpperCase());
                spec = spec.and((r, qry, cb) -> cb.equal(r.get("provenance"), p));
            } catch (IllegalArgumentException e) {
                return List.of();
            }
        }
        if (q != null && !q.isBlank()) {
            String pat = "%" + q.toLowerCase().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
            spec = spec.and((r, qry, cb) -> cb.like(cb.lower(r.get("title")), pat, '\\'));
        }
        return alertRepository.findAll(spec);
    }

    @Transactional(readOnly = true)
    public Alert getAlertById(Long id) {
        return alertRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alert not found"));
    }

    @Transactional
    public Alert updateStatus(Long id, AlertStatus target, String comment, String username) {
        if (target == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Target status is required");
        }
        Alert alert = getAlertById(id);
        AlertStatus current = alert.getStatus();
        Set<AlertStatus> allowed = ALLOWED_TRANSITIONS.getOrDefault(current, Set.of());
        if (!allowed.contains(target)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Invalid alert status transition from " + current + " to " + target);
        }

        alert.setStatus(target);
        alert.setUpdatedAt(Instant.now());
        alert.setUpdatedBy(username != null ? username : "system");
        if (comment != null && !comment.isBlank()) {
            String clean = SafeText.sanitise(comment);
            alert.setDescription((alert.getDescription() != null ? alert.getDescription() : "")
                    + "\n[" + alert.getUpdatedBy() + " -> " + target + "]: " + clean);
        }
        Alert saved = alertRepository.save(alert);
        auditService.record(alert.getUpdatedBy(), "ALERT_STATUS", "alert", saved.getId(),
                "Transitioned " + current + " -> " + target);
        return saved;
    }

    @RestController
    @RequestMapping("/api/alerts")
    public static class AlertController {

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
}
