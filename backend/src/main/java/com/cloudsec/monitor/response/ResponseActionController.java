package com.cloudsec.monitor.response;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;
import java.util.List;

@RestController
@RequestMapping("/api/response-actions")
public class ResponseActionController {

    private final ResponseActionService service;

    public ResponseActionController(ResponseActionService service) {
        this.service = service;
    }

    @PostMapping
    public ResponseEntity<ResponseAction> propose(
            @RequestBody ResponseActionService.ProposeRequest req,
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
            @RequestBody ResponseActionService.ApproveRequest req,
            Principal principal) {
        String actor = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(service.approve(id, req, actor));
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ResponseAction> reject(
            @PathVariable Long id,
            @RequestBody(required = false) ResponseActionService.NoteRequest req,
            Principal principal) {
        String actor = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(service.reject(id, req, actor));
    }

    @PostMapping("/{id}/revert")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ResponseAction> revert(
            @PathVariable Long id,
            @RequestBody(required = false) ResponseActionService.NoteRequest req,
            Principal principal) {
        String actor = principal != null ? principal.getName() : "anonymous";
        return ResponseEntity.ok(service.revert(id, req, actor));
    }
}
