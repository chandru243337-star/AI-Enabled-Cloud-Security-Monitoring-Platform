package com.cloudsec.monitor.detection;

import com.cloudsec.monitor.alerts.AlertService;
import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.correlation.CorrelationService;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.DetectionRuleEvaluator;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.FindingDraft;
import com.cloudsec.monitor.detection.rules.DetectionRuleSupport.RuleContext;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.logs.CloudLog;
import com.cloudsec.monitor.logs.CloudLogRepository;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.InputStream;
import java.security.Principal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
public class DetectionRunService {

    private static final int MAX_LOGS_PER_RUN = 50_000;

    private final DetectionRuleRepository ruleRepository;
    private final DetectionRunRepository runRepository;
    private final CloudLogRepository logRepository;
    private final FindingRepository findingRepository;
    private final Map<String, DetectionRuleEvaluator> evaluators;
    private final CorrelationService correlationService;
    private final AlertService alertService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public DetectionRunService(DetectionRuleRepository ruleRepository,
                               DetectionRunRepository runRepository,
                               CloudLogRepository logRepository,
                               FindingRepository findingRepository,
                               List<DetectionRuleEvaluator> evaluatorList,
                               CorrelationService correlationService,
                               AlertService alertService,
                               AuditService auditService,
                               ObjectMapper objectMapper) {
        this.ruleRepository = ruleRepository;
        this.runRepository = runRepository;
        this.logRepository = logRepository;
        this.findingRepository = findingRepository;
        this.correlationService = correlationService;
        this.alertService = alertService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
        this.evaluators = new HashMap<>();
        for (DetectionRuleEvaluator e : evaluatorList) {
            this.evaluators.put(e.ruleId(), e);
        }
    }

    @PostConstruct
    @Transactional
    public void seedRulesIfEmpty() {
        if (ruleRepository.count() > 0) return;
        try (InputStream is = new ClassPathResource("seed/detection-rule-defaults.json").getInputStream()) {
            List<SeedRule> seeds = objectMapper.readValue(is, new TypeReference<>() {});
            for (SeedRule s : seeds) {
                DetectionRule r = new DetectionRule();
                r.setRuleId(s.ruleId());
                r.setName(s.name());
                r.setCategory(s.category());
                r.setSeverity(Severity.valueOf(s.severity()));
                r.setEnabled(s.enabled());
                r.setDescription(s.description());
                r.setParamsJson(s.paramsJson());
                ruleRepository.save(r);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Failed to seed detection rules", e);
        }
    }

    @Transactional(readOnly = true)
    public List<DetectionRule> getAllRules() {
        return ruleRepository.findAll();
    }

    @Transactional(readOnly = true)
    public List<DetectionRun> getAllRuns() {
        return runRepository.findAllByOrderByStartedAtDesc();
    }

    @Transactional
    public DetectionRule updateRule(String ruleId, UpdateRuleRequest req, String username) {
        DetectionRule rule = ruleRepository.findById(ruleId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Rule not found: " + ruleId));

        if (req.enabled() != null) {
            rule.setEnabled(req.enabled());
        }
        if (req.severity() != null) {
            try {
                rule.setSeverity(Severity.valueOf(req.severity().toUpperCase()));
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid severity: " + req.severity());
            }
        }
        if (req.paramsJson() != null) {
            try {
                Map<String, Object> parsed = objectMapper.readValue(req.paramsJson(), new TypeReference<>() {});
                Object wm = parsed.get("windowMinutes");
                if (wm instanceof Number n) {
                    if (n.intValue() <= 0 || n.intValue() > 1440) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "windowMinutes must be 1..1440");
                    }
                }
                for (Map.Entry<String, Object> entry : parsed.entrySet()) {
                    if (entry.getValue() instanceof Number n && n.longValue() <= 0 && !entry.getKey().equals("businessStartHour")) {
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, entry.getKey() + " must be positive");
                    }
                }
                rule.setParamsJson(req.paramsJson());
            } catch (ResponseStatusException rse) {
                throw rse;
            } catch (Exception e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid paramsJson");
            }
        }

        rule.setUpdatedBy(username != null ? username : "system");
        rule.setUpdatedAt(Instant.now());
        DetectionRule saved = ruleRepository.save(rule);
        auditService.record(rule.getUpdatedBy(), "RULE_UPDATE", "detection_rule", null,
                "Updated rule " + ruleId);
        return saved;
    }

    @Transactional
    public DetectionRun runDetection(RunRequest req, String username) {
        DetectionRun run = new DetectionRun();
        run.setStartedAt(Instant.now());
        run.setStatus("RUNNING");
        run.setTriggeredBy(username != null ? username : "system");

        String scope = (req != null && req.scope() != null) ? req.scope().toUpperCase() : "ALL";
        run.setScope(scope);

        List<CloudLog> logs = loadScopedLogs(req, scope);
        run.setLogsScanned(logs.size());

        int created = 0;
        int updated = 0;

        List<DetectionRule> enabledRules = ruleRepository.findByEnabledTrue();
        for (DetectionRule rule : enabledRules) {
            DetectionRuleEvaluator evaluator = evaluators.get(rule.getRuleId());
            if (evaluator == null) continue;

            Map<String, Object> params = parseParams(rule.getParamsJson());
            RuleContext ctx = new RuleContext(rule.getRuleId(), rule.getCategory(), rule.getSeverity(), params, logs);
            List<FindingDraft> drafts = evaluator.evaluate(ctx);

            for (FindingDraft d : drafts) {
                if (d.firstSeen() == null || d.lastSeen() == null) continue;
                Instant truncatedFirst = d.firstSeen().truncatedTo(ChronoUnit.MINUTES);
                Provenance prov = d.provenance() != null ? d.provenance() : Provenance.SAMPLE;
                String dedupeKey = HashUtils.sha256(
                        d.ruleId() + "|" + d.entityKey() + "|" + truncatedFirst.toString() + "|" + prov.name());

                Optional<Finding> existingOpt = findingRepository.findByDedupeKey(dedupeKey);
                if (existingOpt.isPresent()) {
                    Finding f = existingOpt.get();
                    f.setLastSeen(d.lastSeen());
                    f.setObservedValue(d.observedValue());
                    f.setSeverity(d.severity());
                    f.setExplanation(d.explanation());
                    f.setUpdatedAt(Instant.now());
                    findingRepository.save(f);
                    updated++;
                } else {
                    Finding f = new Finding();
                    f.setCategory(d.category());
                    f.setRuleId(d.ruleId());
                    f.setTitle(d.title());
                    f.setSeverity(d.severity());
                    f.setEntityType(d.entityType());
                    f.setEntityKey(d.entityKey());
                    f.setRelatedKeys(d.relatedKeys());
                    f.setFirstSeen(d.firstSeen());
                    f.setLastSeen(d.lastSeen());
                    f.setObservedValue(d.observedValue());
                    f.setThresholdValue(d.thresholdValue());
                    f.setExplanation(d.explanation());
                    f.setRecommendedAction(d.recommendedAction());
                    f.setProvenance(prov);
                    f.setActive(true);
                    f.setDedupeKey(dedupeKey);
                    f.setEvidenceJson(buildEvidenceJson(d));
                    Instant now = Instant.now();
                    f.setCreatedAt(now);
                    f.setUpdatedAt(now);
                    findingRepository.save(f);
                    created++;
                }
            }
        }

        int eventsCount = correlationService.correlateDetectionFindings(30);
        int alertsCreated = alertService.generateAlertsFromEvents();
        run.setFindingsCreated(created);
        run.setFindingsUpdated(updated);
        run.setEventsCreated(eventsCount);
        run.setStatus("COMPLETED");
        run.setFinishedAt(Instant.now());
        DetectionRun saved = runRepository.save(run);

        try {
            auditService.record(run.getTriggeredBy(), "DETECTION_RUN", "detection_run", saved.getId(),
                    "Scope=" + scope + ", logs=" + logs.size() + ", created=" + created + ", updated=" + updated + ", alerts=" + alertsCreated);
        } catch (Exception e) {
            org.slf4j.LoggerFactory.getLogger(DetectionRunService.class).warn("Failed to write audit log for detection run", e);
        }

        return saved;
    }

    private List<CloudLog> loadScopedLogs(RunRequest req, String scope) {
        if ("RANGE".equals(scope) && req != null && req.from() != null && req.to() != null) {
            long count = logRepository.countByEventTimeBetween(req.from(), req.to());
            if (count > MAX_LOGS_PER_RUN) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Scope exceeds maximum 50,000 logs per detection run. Narrow the scope.");
            }
        } else if ("UPLOAD".equals(scope) && req != null && req.uploadId() != null) {
            long count = logRepository.countByUploadId(req.uploadId());
            if (count > MAX_LOGS_PER_RUN) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Scope exceeds maximum 50,000 logs per detection run. Narrow the scope.");
            }
        } else {
            long count = logRepository.count();
            if (count > MAX_LOGS_PER_RUN) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Scope exceeds maximum 50,000 logs per detection run. Narrow the scope.");
            }
        }

        PageRequest limit = PageRequest.of(0, MAX_LOGS_PER_RUN);
        Page<CloudLog> page;
        if ("UPLOAD".equals(scope) && req != null && req.uploadId() != null) {
            page = logRepository.findByUploadIdOrderedByEventTime(req.uploadId(), limit);
        } else if ("RANGE".equals(scope) && req != null && req.from() != null && req.to() != null) {
            page = logRepository.findByTimeRangeOrderedByEventTime(req.from(), req.to(), limit);
        } else {
            page = logRepository.findAllOrderedByEventTime(limit);
        }
        return page.getContent();
    }

    private Map<String, Object> parseParams(String json) {
        if (json == null || json.isBlank()) return Collections.emptyMap();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception e) {
            return Collections.emptyMap();
        }
    }

    private String buildEvidenceJson(FindingDraft d) {
        try {
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("ruleId", d.ruleId());
            ev.put("observed", d.observedValue());
            ev.put("threshold", d.thresholdValue());
            ev.put("firstSeen", d.firstSeen().toString());
            ev.put("lastSeen", d.lastSeen().toString());
            ev.put("entity", d.entityKey());
            ev.put("sampleLogIds", d.sampleLogIds());
            return objectMapper.writeValueAsString(ev);
        } catch (Exception e) {
            return "{}";
        }
    }

    public record SeedRule(String ruleId, String name, String category, String severity,
                           boolean enabled, String description, String paramsJson) {}

    public record RunRequest(String scope, Long uploadId, Instant from, Instant to) {}

    public record UpdateRuleRequest(Boolean enabled, String severity, String paramsJson) {}

    @RestController
    @RequestMapping("/api/detections")
    public static class DetectionController {

        private final DetectionRunService detectionRunService;

        public DetectionController(DetectionRunService detectionRunService) {
            this.detectionRunService = detectionRunService;
        }

        @PostMapping("/run")
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<DetectionRun> runDetection(
                @RequestBody(required = false) RunRequest req,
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
                @RequestBody UpdateRuleRequest req,
                Principal principal) {
            String username = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(detectionRunService.updateRule(ruleId, req, username));
        }

        @GetMapping("/runs")
        public ResponseEntity<List<DetectionRun>> getRuns() {
            return ResponseEntity.ok(detectionRunService.getAllRuns());
        }
    }
}
