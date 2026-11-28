package com.cloudsec.monitor.network;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;

@RestController
@RequestMapping("/api/network")
public class NetworkController {

    private final NetworkAnalysisService networkAnalysisService;

    public NetworkController(NetworkAnalysisService networkAnalysisService) {
        this.networkAnalysisService = networkAnalysisService;
    }

    @GetMapping("/summary")
    public ResponseEntity<NetworkAnalysisService.NetworkSummary> getSummary(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(required = false) String sourceIp,
            @RequestParam(required = false) String destIp,
            @RequestParam(required = false) String protocol,
            @RequestParam(required = false) String outcome
    ) {
        return ResponseEntity.ok(networkAnalysisService.getSummary(from, to, sourceIp, destIp, protocol, outcome));
    }
}
