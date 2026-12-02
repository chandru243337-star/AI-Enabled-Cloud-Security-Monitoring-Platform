package com.cloudsec.monitor.incidents;

import com.cloudsec.monitor.alerts.Alert;
import com.cloudsec.monitor.alerts.AlertRepository;
import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.DomainEnums.AlertStatus;
import com.cloudsec.monitor.common.DomainEnums.IncidentStatus;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.cloudsec.monitor.common.DomainEnums.Severity;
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
public class IncidentService {

    private static final Map<IncidentStatus, Set<IncidentStatus>> ALLOWED_TRANSITIONS = Map.of(
            IncidentStatus.OPEN, Set.of(IncidentStatus.INVESTIGATING),
            IncidentStatus.INVESTIGATING, Set.of(IncidentStatus.CONTAINED),
            IncidentStatus.CONTAINED, Set.of(IncidentStatus.RESOLVED),
            IncidentStatus.RESOLVED, Set.of(IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING),
            IncidentStatus.CLOSED, Set.of()
    );

    private final IncidentRepository incidentRepository;
    private final IncidentTimelineRepository timelineRepository;
    private final AlertRepository alertRepository;
    private final AuditService auditService;

    public IncidentService(IncidentRepository incidentRepository,
                           IncidentTimelineRepository timelineRepository,
                           AlertRepository alertRepository,
                           AuditService auditService) {
        this.incidentRepository = incidentRepository;
        this.timelineRepository = timelineRepository;
        this.alertRepository = alertRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Incident createIncident(CreateIncidentRequest req, String username) {
        if (req.title() == null || req.title().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Title is required");
        }
        if (req.alertIds() == null || req.alertIds().isEmpty() || req.alertIds().size() > 20) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "alertIds must contain 1..20 IDs");
        }

        List<Alert> alerts = loadAndValidateAlerts(req.alertIds());
        Severity maxSev = Severity.INFO;
        for (Alert a : alerts) {
            if (a.getSeverity().ordinal() > maxSev.ordinal()) maxSev = a.getSeverity();
        }

        String actor = username != null ? username : "system";
        Instant now = Instant.now();

        Incident inc = new Incident();
        inc.setTitle(SafeText.sanitise(req.title()));
        inc.setDescription(req.description() != null ? SafeText.sanitise(req.description()) : null);
        inc.setSeverity(maxSev);
        inc.setStatus(IncidentStatus.OPEN);
        inc.setAssignee(req.assignee() != null && !req.assignee().isBlank() ? SafeText.sanitise(req.assignee()) : null);
        inc.setCreatedBy(actor);
        inc.setCreatedAt(now);
        inc.setUpdatedAt(now);

        Incident saved = incidentRepository.save(inc);
        linkAlertsInternal(saved, alerts, actor);
        addTimeline(saved.getId(), "CREATED", actor, "Incident created with " + alerts.size() + " alert(s)");
        auditService.record(actor, "INCIDENT_CREATE", "incident", saved.getId(), saved.getTitle());
        return saved;
    }

    @Transactional(readOnly = true)
    public List<Incident> getAllIncidents() {
        return incidentRepository.findAll();
    }

    @Transactional(readOnly = true)
    public IncidentDetail getIncidentDetail(Long id) {
        Incident inc = incidentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found"));
        List<Alert> alerts = alertRepository.findAll().stream()
                .filter(a -> id.equals(a.getIncidentId()))
                .toList();
        List<IncidentTimelineEntry> timeline = timelineRepository.findByIncidentIdOrderByCreatedAtAsc(id);
        return new IncidentDetail(inc, alerts, timeline);
    }

    @Transactional
    public Incident updateStatus(Long id, IncidentStatus target, String username) {
        if (target == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Target status is required");
        }
        Incident inc = incidentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found"));
        IncidentStatus current = inc.getStatus();
        if (!ALLOWED_TRANSITIONS.getOrDefault(current, Set.of()).contains(target)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Invalid incident transition from " + current + " to " + target);
        }

        String actor = username != null ? username : "system";
        Instant now = Instant.now();
        inc.setStatus(target);
        inc.setUpdatedAt(now);
        if (target == IncidentStatus.CLOSED) {
            inc.setClosedAt(now);
        }
        Incident saved = incidentRepository.save(inc);
        addTimeline(id, "STATUS", actor, "Status changed " + current + " -> " + target);
        auditService.record(actor, "INCIDENT_STATUS", "incident", id, current + " -> " + target);
        return saved;
    }

    @Transactional
    public Incident updateAssignee(Long id, String assignee, String username) {
        Incident inc = incidentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found"));
        String actor = username != null ? username : "system";
        inc.setAssignee(assignee != null && !assignee.isBlank() ? SafeText.sanitise(assignee) : null);
        inc.setUpdatedAt(Instant.now());
        Incident saved = incidentRepository.save(inc);
        addTimeline(id, "ASSIGNEE", actor, "Assignee set to " + (inc.getAssignee() != null ? inc.getAssignee() : "unassigned"));
        return saved;
    }

    @Transactional
    public IncidentTimelineEntry addNote(Long id, String text, String username) {
        if (text == null || text.isBlank() || text.length() > 2000) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Note text must be 1..2000 characters");
        }
        incidentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found"));
        String actor = username != null ? username : "system";
        return addTimeline(id, "NOTE", actor, SafeText.sanitise(text));
    }

    @Transactional
    public Incident linkAlerts(Long id, List<Long> alertIds, String username) {
        if (alertIds == null || alertIds.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "alertIds required");
        }
        Incident inc = incidentRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found"));
        List<Alert> alerts = loadAndValidateAlerts(alertIds);
        String actor = username != null ? username : "system";
        linkAlertsInternal(inc, alerts, actor);

        Severity maxSev = inc.getSeverity();
        for (Alert a : alerts) {
            if (a.getSeverity().ordinal() > maxSev.ordinal()) maxSev = a.getSeverity();
        }
        inc.setSeverity(maxSev);
        inc.setUpdatedAt(Instant.now());
        Incident saved = incidentRepository.save(inc);
        addTimeline(id, "ALERTS_LINKED", actor, "Linked " + alerts.size() + " additional alert(s)");
        return saved;
    }

    private List<Alert> loadAndValidateAlerts(List<Long> alertIds) {
        List<Alert> alerts = new ArrayList<>();
        for (Long aid : alertIds) {
            Alert a = alertRepository.findById(aid)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alert not found: " + aid));
            if (a.getIncidentId() != null) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Alert " + aid + " is already linked to incident " + a.getIncidentId());
            }
            alerts.add(a);
        }
        return alerts;
    }

    private void linkAlertsInternal(Incident inc, List<Alert> alerts, String actor) {
        for (Alert a : alerts) {
            a.setIncidentId(inc.getId());
            if (a.getStatus() == AlertStatus.NEW || a.getStatus() == AlertStatus.ACKNOWLEDGED) {
                a.setStatus(AlertStatus.IN_PROGRESS);
            }
            a.setUpdatedBy(actor);
            a.setUpdatedAt(Instant.now());
            alertRepository.save(a);
        }
    }

    private IncidentTimelineEntry addTimeline(Long incidentId, String type, String actor, String msg) {
        IncidentTimelineEntry e = new IncidentTimelineEntry();
        e.setIncidentId(incidentId);
        e.setEntryType(type);
        e.setActor(actor);
        e.setMessage(msg);
        e.setCreatedAt(Instant.now());
        return timelineRepository.save(e);
    }

    public record CreateIncidentRequest(String title, String description, List<Long> alertIds, String assignee) {}
    public record IncidentDetail(Incident incident, List<Alert> alerts, List<IncidentTimelineEntry> timeline) {}

    @RestController
    @RequestMapping("/api/incidents")
    public static class IncidentController {

        private final IncidentService incidentService;

        public IncidentController(IncidentService incidentService) {
            this.incidentService = incidentService;
        }

        @PostMapping
        public ResponseEntity<Incident> createIncident(
                @RequestBody CreateIncidentRequest req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(incidentService.createIncident(req, actor));
        }

        @GetMapping
        public ResponseEntity<List<Incident>> getAll() {
            return ResponseEntity.ok(incidentService.getAllIncidents());
        }

        @GetMapping("/{id}")
        public ResponseEntity<IncidentDetail> getDetail(@PathVariable Long id) {
            return ResponseEntity.ok(incidentService.getIncidentDetail(id));
        }

        @PatchMapping("/{id}/status")
        public ResponseEntity<Incident> updateStatus(
                @PathVariable Long id,
                @RequestBody StatusReq req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(incidentService.updateStatus(id, req.status(), actor));
        }

        @PatchMapping("/{id}/assignee")
        public ResponseEntity<Incident> updateAssignee(
                @PathVariable Long id,
                @RequestBody AssigneeReq req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(incidentService.updateAssignee(id, req.assignee(), actor));
        }

        @PostMapping("/{id}/notes")
        public ResponseEntity<IncidentTimelineEntry> addNote(
                @PathVariable Long id,
                @RequestBody NoteReq req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(incidentService.addNote(id, req.text(), actor));
        }

        @PostMapping("/{id}/alerts")
        public ResponseEntity<Incident> linkAlerts(
                @PathVariable Long id,
                @RequestBody AlertsReq req,
                Principal principal) {
            String actor = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(incidentService.linkAlerts(id, req.alertIds(), actor));
        }

        public record StatusReq(IncidentStatus status) {}
        public record AssigneeReq(String assignee) {}
        public record NoteReq(String text) {}
        public record AlertsReq(List<Long> alertIds) {}
    }
}
