package com.cloudsec.monitor.correlation;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/security-events")
public class SecurityEventController {

    private final CorrelationService correlationService;

    public SecurityEventController(CorrelationService correlationService) {
        this.correlationService = correlationService;
    }

    @GetMapping
    public ResponseEntity<List<SecurityEvent>> getEvents() {
        return ResponseEntity.ok(correlationService.getAllEvents());
    }

    @GetMapping("/{id}")
    public ResponseEntity<SecurityEvent> getEventById(@PathVariable Long id) {
        return ResponseEntity.ok(correlationService.getEventById(id));
    }
}
