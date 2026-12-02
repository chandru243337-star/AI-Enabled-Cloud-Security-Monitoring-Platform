package com.cloudsec.monitor.response;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.CommonUtils.IpUtils;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.cloudsec.monitor.incidents.IncidentTimelineEntry;
import com.cloudsec.monitor.incidents.IncidentTimelineRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Set;

@Service
public class ResponseActionService {

    private static final Set<String> VALID_TYPES = Set.of(
            "BLOCK_IP_SIM", "FLAG_ACCOUNT_SIM", "CONTAIN_RESOURCE_SIM"
    );

    private final ResponseActionRepository repository;
    private final IncidentTimelineRepository timelineRepository;
    private final AuditService auditService;
    private final boolean safeTestMode;

    public ResponseActionService(ResponseActionRepository repository,
                                 IncidentTimelineRepository timelineRepository,
                                 AuditService auditService,
                                 @Value("${app.response.safe-test-mode:true}") boolean safeTestMode) {
        this.repository = repository;
        this.timelineRepository = timelineRepository;
        this.auditService = auditService;
        this.safeTestMode = safeTestMode;
    }

    @Transactional
    public ResponseAction propose(ProposeRequest req, String username) {
        if (req.actionType() == null || !VALID_TYPES.contains(req.actionType().toUpperCase())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid actionType");
        }
        String type = req.actionType().toUpperCase();
        if (req.targetValue() == null || req.targetValue().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "targetValue is required");
        }
        String target = SafeText.sanitise(req.targetValue().trim());
        if ("BLOCK_IP_SIM".equals(type) && !IpUtils.isValidIp(target)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "BLOCK_IP_SIM targetValue must be a valid IP literal");
        }
        if ("BLOCK_IP_SIM".equals(type)) {
            boolean alreadyBlocked = repository.findAll().stream()
                    .anyMatch(a -> "BLOCK_IP_SIM".equals(a.getActionType())
                            && "EXECUTED_SIM".equals(a.getStatus())
                            && target.equals(a.getTargetValue()));
            if (alreadyBlocked) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "IP " + target + " is already blocked in simulation");
            }
        }
        if (req.reason() == null || req.reason().trim().length() < 10) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Reason must be at least 10 characters");
        }

        String actor = username != null ? username : "system";
        ResponseAction action = new ResponseAction();
        action.setActionType(type);
        action.setTargetValue(target);
        action.setIncidentId(req.incidentId());
        action.setAlertId(req.alertId());
        action.setReason(SafeText.sanitise(req.reason().trim()));
        action.setStatus("PROPOSED");
        action.setRequestedBy(actor);
        action.setRequestedAt(Instant.now());

        ResponseAction saved = repository.save(action);
        appendIncidentTimeline(saved.getIncidentId(), actor, "Proposed simulated action " + type + " on " + target);
        auditService.record(actor, "RESPONSE_PROPOSED", "response_action", saved.getId(), type + " " + target);
        return saved;
    }

    @Transactional(readOnly = true)
    public List<ResponseAction> getAll() {
        return repository.findAll();
    }

    @Transactional(readOnly = true)
    public ResponseAction getById(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Response action not found"));
    }

    @Transactional(readOnly = true)
    public List<ResponseAction> getActiveBlocklist() {
        return repository.findAll().stream()
                .filter(a -> "BLOCK_IP_SIM".equals(a.getActionType()) && "EXECUTED_SIM".equals(a.getStatus()))
                .toList();
    }

    @Transactional
    public ResponseAction approve(Long id, ApproveRequest req, String username) {
        if (!safeTestMode) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Safe test mode is off; simulated responses disabled");
        }
        if (req == null || !Boolean.TRUE.equals(req.confirmSimulation())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "confirmSimulation must be true");
        }
        if (req.note() == null || req.note().trim().length() < 5) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Approval note must be at least 5 characters");
        }
        ResponseAction action = getById(id);
        if (!"PROPOSED".equals(action.getStatus())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only PROPOSED actions can be approved");
        }

        String actor = username != null ? username : "system";
        action.setStatus("EXECUTED_SIM");
        action.setDecidedBy(actor);
        action.setDecidedAt(Instant.now());
        action.setDecisionNote(SafeText.sanitise(req.note().trim()));
        ResponseAction saved = repository.save(action);

        appendIncidentTimeline(saved.getIncidentId(), actor, "Approved simulated action " + saved.getActionType() + " on " + saved.getTargetValue());
        auditService.record(actor, "RESPONSE_APPROVED", "response_action", id, saved.getActionType() + " " + saved.getTargetValue());
        return saved;
    }

    @Transactional
    public ResponseAction reject(Long id, NoteRequest req, String username) {
        if (!safeTestMode) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Safe test mode is off; simulated responses disabled");
        }
        ResponseAction action = getById(id);
        if (!"PROPOSED".equals(action.getStatus())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only PROPOSED actions can be rejected");
        }
        String actor = username != null ? username : "system";
        action.setStatus("REJECTED");
        action.setDecidedBy(actor);
        action.setDecidedAt(Instant.now());
        action.setDecisionNote(req != null && req.note() != null ? SafeText.sanitise(req.note().trim()) : "Rejected");
        ResponseAction saved = repository.save(action);

        appendIncidentTimeline(saved.getIncidentId(), actor, "Rejected simulated action " + saved.getActionType());
        auditService.record(actor, "RESPONSE_REJECTED", "response_action", id, saved.getActionType());
        return saved;
    }

    @Transactional
    public ResponseAction revert(Long id, NoteRequest req, String username) {
        if (!safeTestMode) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Safe test mode is off; simulated responses disabled");
        }
        ResponseAction action = getById(id);
        if (!"EXECUTED_SIM".equals(action.getStatus())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only EXECUTED_SIM actions can be reverted");
        }
        String actor = username != null ? username : "system";
        action.setStatus("REVERTED");
        action.setRevertedBy(actor);
        action.setRevertedAt(Instant.now());
        ResponseAction saved = repository.save(action);

        appendIncidentTimeline(saved.getIncidentId(), actor, "Reverted simulated action " + saved.getActionType() + " on " + saved.getTargetValue());
        auditService.record(actor, "RESPONSE_REVERTED", "response_action", id, saved.getActionType());
        return saved;
    }

    private void appendIncidentTimeline(Long incidentId, String actor, String msg) {
        if (incidentId == null) return;
        IncidentTimelineEntry e = new IncidentTimelineEntry();
        e.setIncidentId(incidentId);
        e.setEntryType("RESPONSE");
        e.setActor(actor);
        e.setMessage(msg);
        e.setCreatedAt(Instant.now());
        timelineRepository.save(e);
    }

    public record ProposeRequest(String actionType, String targetValue, Long incidentId, Long alertId, String reason) {}
    public record ApproveRequest(Boolean confirmSimulation, String note) {}
    public record NoteRequest(String note) {}

    @RestController
    @RequestMapping("/api/response-actions")
    public static class ResponseActionController {

        private final ResponseActionService service;

        public ResponseActionController(ResponseActionService service) {
            this.service = service;
        }

        @PostMapping
        public ResponseEntity<ResponseAction> propose(
                @RequestBody ProposeRequest req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(service.propose(req, actor));
        }

        @GetMapping
        public ResponseEntity<List<ResponseAction>> getAll() {
            return ResponseEntity.ok(service.getAll());
        }

        @GetMapping("/{id}")
        public ResponseEntity<ResponseAction> getById(@PathVariable Long id) {
            return ResponseEntity.ok(service.getById(id));
        }

        @GetMapping("/blocklist")
        public ResponseEntity<List<ResponseAction>> getBlocklist() {
            return ResponseEntity.ok(service.getActiveBlocklist());
        }

        @PostMapping("/{id}/approve")
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<ResponseAction> approve(
                @PathVariable Long id,
                @RequestBody ApproveRequest req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(service.approve(id, req, actor));
        }

        @PostMapping("/{id}/reject")
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<ResponseAction> reject(
                @PathVariable Long id,
                @RequestBody(required = false) NoteRequest req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(service.reject(id, req, actor));
        }

        @PostMapping("/{id}/revert")
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<ResponseAction> revert(
                @PathVariable Long id,
                @RequestBody(required = false) NoteRequest req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(service.revert(id, req, actor));
        }
    }
}
