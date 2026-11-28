package com.cloudsec.monitor.incidents;

import com.cloudsec.monitor.common.IncidentStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.List;

@RestController
@RequestMapping("/api/incidents")
public class IncidentController {

    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    @PostMapping
    public ResponseEntity<Incident> createIncident(
            @RequestBody IncidentService.CreateIncidentRequest req,
            Principal principal) {
        String actor = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(incidentService.createIncident(req, actor));
    }

    @GetMapping
    public ResponseEntity<List<Incident>> getAll() {
        return ResponseEntity.ok(incidentService.getAllIncidents());
    }

    @GetMapping("/{id}")
    public ResponseEntity<IncidentService.IncidentDetail> getDetail(@PathVariable Long id) {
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
