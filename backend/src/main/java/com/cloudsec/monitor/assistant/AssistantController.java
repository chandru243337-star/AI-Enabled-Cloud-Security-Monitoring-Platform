package com.cloudsec.monitor.assistant;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/assistant")
public class AssistantController {

    private final AssistantService assistantService;

    public AssistantController(AssistantService assistantService) {
        this.assistantService = assistantService;
    }

    @GetMapping("/status")
    public ResponseEntity<AssistantService.StatusResponse> status() {
        return ResponseEntity.ok(assistantService.getStatus());
    }

    @PostMapping("/ask")
    public ResponseEntity<AssistantService.AskResponse> ask(@RequestBody AskRequest req) {
        return ResponseEntity.ok(assistantService.ask(req != null ? req.question() : null));
    }

    public record AskRequest(String question) {}
}
