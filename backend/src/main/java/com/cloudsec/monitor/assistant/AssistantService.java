package com.cloudsec.monitor.assistant;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.IncidentStatus;
import com.cloudsec.monitor.common.CommonUtils.IpUtils;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.compliance.ComplianceService;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.incidents.IncidentRepository;
import com.cloudsec.monitor.logs.CloudLogRepository;
import com.cloudsec.monitor.response.ResponseActionService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class AssistantService {

    private static final Pattern RULE_PATTERN = Pattern.compile("\\b(ANOM-\\d{3}|INTR-\\d{3}|CSPM-\\d{3})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern IP_PATTERN = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final String DISCLAIMER = "Answers are grounded solely in local application data (SAMPLE/simulated). No external actions are taken.";

    private final CloudLogRepository logRepository;
    private final FindingRepository findingRepository;
    private final AlertRepository alertRepository;
    private final IncidentRepository incidentRepository;
    private final ComplianceService complianceService;
    private final ResponseActionService responseService;
    private final String llmProvider;

    public AssistantService(CloudLogRepository logRepository,
                            FindingRepository findingRepository,
                            AlertRepository alertRepository,
                            IncidentRepository incidentRepository,
                            ComplianceService complianceService,
                            ResponseActionService responseService,
                            @Value("${app.llm.provider:NONE}") String llmProvider) {
        this.logRepository = logRepository;
        this.findingRepository = findingRepository;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.complianceService = complianceService;
        this.responseService = responseService;
        this.llmProvider = llmProvider;
    }

    public StatusResponse getStatus() {
        boolean isLlm = !"NONE".equalsIgnoreCase(llmProvider);
        return new StatusResponse(isLlm ? "LLM" : "FALLBACK", isLlm);
    }

    @Transactional(readOnly = true)
    public AskResponse ask(String question) {
        if (question == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Question must be 1..500 characters");
        }
        String q = question.trim();
        if (q.isEmpty() || q.length() > 500) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Question must be 1..500 characters");
        }
        String lower = q.toLowerCase();
        List<SourceRef> sources = new ArrayList<>();

        // 1. Rule ID lookup
        Matcher ruleM = RULE_PATTERN.matcher(q);
        if (ruleM.find()) {
            String ruleId = ruleM.group(1).toUpperCase();
            List<Finding> matches = findingRepository.findAll().stream()
                    .filter(f -> ruleId.equalsIgnoreCase(f.getRuleId()))
                    .toList();
            if (matches.isEmpty()) {
                return new AskResponse("I don't have data on that: no findings recorded for rule " + ruleId + ".", "FALLBACK", sources, DISCLAIMER);
            }
            Finding first = matches.get(0);
            sources.add(new SourceRef("FINDING", String.valueOf(first.getId()), ruleId + ": " + first.getTitle()));
            String ans = String.format("Rule %s has %d finding(s). Example: %s (%s). Explanation: %s Recommended: %s",
                    ruleId, matches.size(), first.getTitle(), first.getSeverity(),
                    first.getExplanation() != null ? first.getExplanation() : "N/A",
                    first.getRecommendedAction() != null ? first.getRecommendedAction() : "Review finding.");
            return new AskResponse(ans, "FALLBACK", sources, DISCLAIMER);
        }

        // 2. IP lookup
        Matcher ipM = IP_PATTERN.matcher(q);
        if (ipM.find()) {
            String ip = ipM.group(1);
            if (IpUtils.isValidIp(ip)) {
                long fCount = findingRepository.findAll().stream()
                        .filter(f -> (f.getEntityKey() != null && f.getEntityKey().contains(ip))
                                || (f.getRelatedKeys() != null && f.getRelatedKeys().contains(ip)))
                        .count();
                boolean blocked = responseService.getActiveBlocklist().stream()
                        .anyMatch(a -> ip.equals(a.getTargetValue()));
                if (fCount == 0 && !blocked) {
                    return new AskResponse("I don't have data on that: no findings or simulated blocks for IP " + ip + ".", "FALLBACK", sources, DISCLAIMER);
                }
                return new AskResponse(String.format("IP %s appears in %d finding(s). Simulated block active: %s.",
                        ip, fCount, blocked ? "YES" : "NO"), "FALLBACK", sources, DISCLAIMER);
            }
        }

        // 3. Compliance
        if (lower.contains("compliance") || lower.contains("nist")) {
            ComplianceService.ComplianceSummary s = complianceService.getSummary();
            return new AskResponse(String.format("NIST CSF 2.0 completion is %.1f%% (%d/%d implemented, %d partial, %d open gaps).",
                    s.completionPercent(), s.implemented(), s.totalControls(), s.partial(), s.gaps().size()),
                    "FALLBACK", sources, DISCLAIMER);
        }

        // 4. Alerts
        if (lower.contains("alert")) {
            long openAlerts = alertRepository.findAll().stream()
                    .filter(a -> a.getStatus() != AlertStatus.RESOLVED && a.getStatus() != AlertStatus.FALSE_POSITIVE)
                    .count();
            return new AskResponse("There are currently " + openAlerts + " open alert(s).", "FALLBACK", sources, DISCLAIMER);
        }

        // 5. Incidents
        if (lower.contains("incident")) {
            long openInc = incidentRepository.findAll().stream()
                    .filter(i -> i.getStatus() != IncidentStatus.CLOSED)
                    .count();
            return new AskResponse("There are currently " + openInc + " non-closed incident(s).", "FALLBACK", sources, DISCLAIMER);
        }

        // 6. CSPM
        if (lower.contains("cspm") || lower.contains("misconfig")) {
            List<Finding> cspm = findingRepository.findByCategoryAndActiveTrue("CSPM");
            return new AskResponse("There are " + cspm.size() + " active CSPM misconfiguration finding(s).", "FALLBACK", sources, DISCLAIMER);
        }

        // 7. Summary / top findings
        if (lower.contains("summary") || lower.contains("overview") || lower.contains("status") || lower.contains("finding")) {
            long logs = logRepository.count();
            long activeFindings = findingRepository.findAll().stream().filter(Finding::isActive).count();
            long critHigh = findingRepository.findAll().stream()
                    .filter(f -> f.isActive() && (f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH))
                    .count();
            return new AskResponse(String.format("Platform summary: %d logs ingested, %d active findings (%d CRITICAL/HIGH), %d alerts, %d incidents.",
                    logs, activeFindings, critHigh, alertRepository.count(), incidentRepository.count()),
                    "FALLBACK", sources, DISCLAIMER);
        }

        return new AskResponse("I don't have data on that. Try asking about summary, alerts, incidents, compliance, CSPM, a rule ID (e.g. INTR-001), or an IP.",
                "FALLBACK", sources, DISCLAIMER);
    }

    public record StatusResponse(String mode, boolean providerConfigured) {}
    public record SourceRef(String type, String id, String label) {}
    public record AskResponse(String answer, String mode, List<SourceRef> sources, String disclaimer) {}

    @RestController
    @RequestMapping("/api/assistant")
    public static class AssistantController {

        private final AssistantService assistantService;

        public AssistantController(AssistantService assistantService) {
            this.assistantService = assistantService;
        }

        @GetMapping("/status")
        public ResponseEntity<StatusResponse> status() {
            return ResponseEntity.ok(assistantService.getStatus());
        }

        @PostMapping("/ask")
        public ResponseEntity<AskResponse> ask(@RequestBody AskRequest req) {
            return ResponseEntity.ok(assistantService.ask(req != null ? req.question() : null));
        }

        public record AskRequest(String question) {}
    }
}
