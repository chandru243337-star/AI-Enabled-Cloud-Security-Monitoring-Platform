package com.cloudsec.monitor.network;

import com.cloudsec.monitor.common.DomainEnums.Outcome;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.cloudsec.monitor.logs.CloudLog;
import com.cloudsec.monitor.logs.CloudLogRepository;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;

@Service
public class NetworkAnalysisService {

    private static final DateTimeFormatter HOUR_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:00").withZone(ZoneOffset.UTC);

    private final CloudLogRepository logRepository;
    private final FindingRepository findingRepository;

    public NetworkAnalysisService(CloudLogRepository logRepository, FindingRepository findingRepository) {
        this.logRepository = logRepository;
        this.findingRepository = findingRepository;
    }

    @Transactional(readOnly = true)
    public NetworkSummary getSummary(Instant from, Instant to, String sourceIp, String destIp,
                                     String protocol, String outcome) {
        List<CloudLog> allFlows = logRepository.findBySourceTypeOrderByEventTimeAsc("VPC_FLOW");
        List<CloudLog> filtered = new ArrayList<>();

        for (CloudLog c : allFlows) {
            if (from != null && c.getEventTime().isBefore(from)) continue;
            if (to != null && c.getEventTime().isAfter(to)) continue;
            if (sourceIp != null && !sourceIp.isBlank() && !sourceIp.equals(c.getSourceIp())) continue;
            if (destIp != null && !destIp.isBlank() && !destIp.equals(c.getDestIp())) continue;
            if (protocol != null && !protocol.isBlank() && !protocol.equalsIgnoreCase(c.getProtocol())) continue;
            if (outcome != null && !outcome.isBlank() && (c.getOutcome() == null || !outcome.equalsIgnoreCase(c.getOutcome().name()))) continue;
            filtered.add(c);
        }

        long totalFlows = filtered.size();
        long sumBytes = 0;
        boolean hasBytes = false;
        long sumPackets = 0;
        boolean hasPackets = false;
        long allowed = 0;
        long denied = 0;

        Map<String, long[]> talkers = new HashMap<>(); // [bytes, flows]
        Map<String, long[]> pairs = new HashMap<>();
        Map<String, long[]> protos = new HashMap<>();
        Map<Integer, Long> ports = new HashMap<>();
        Map<String, Long> deniedSources = new HashMap<>();
        Map<String, Long> bytesByHour = new TreeMap<>();

        for (CloudLog c : filtered) {
            long b = c.getBytes() != null ? c.getBytes() : 0L;
            if (c.getBytes() != null) {
                hasBytes = true;
                sumBytes += b;
            }
            if (c.getPackets() != null) {
                hasPackets = true;
                sumPackets += c.getPackets();
            }
            if (c.getOutcome() == Outcome.ALLOWED) allowed++;
            if (c.getOutcome() == Outcome.DENIED) {
                denied++;
                if (c.getSourceIp() != null) {
                    deniedSources.merge(c.getSourceIp(), 1L, Long::sum);
                }
            }

            if (c.getSourceIp() != null) {
                talkers.computeIfAbsent(c.getSourceIp(), k -> new long[2]);
                talkers.get(c.getSourceIp())[0] += b;
                talkers.get(c.getSourceIp())[1] += 1;
            }
            if (c.getSourceIp() != null && c.getDestIp() != null) {
                String pKey = c.getSourceIp() + " -> " + c.getDestIp();
                pairs.computeIfAbsent(pKey, k -> new long[2]);
                pairs.get(pKey)[0] += b;
                pairs.get(pKey)[1] += 1;
            }
            if (c.getProtocol() != null) {
                String protoName = normalizeProtocol(c.getProtocol());
                protos.computeIfAbsent(protoName, k -> new long[2]);
                protos.get(protoName)[0] += 1;
                protos.get(protoName)[1] += b;
            }
            if (c.getDestPort() != null) {
                ports.merge(c.getDestPort(), 1L, Long::sum);
            }
            if (c.getBytes() != null) {
                String hr = HOUR_FMT.format(c.getEventTime());
                bytesByHour.merge(hr, b, Long::sum);
            }
        }

        List<TalkerMetric> topTalkers = talkers.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue()[0], a.getValue()[0]))
                .limit(10)
                .map(e -> new TalkerMetric(e.getKey(), e.getValue()[0], e.getValue()[1]))
                .toList();

        List<PairMetric> topPairs = pairs.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue()[0], a.getValue()[0]))
                .limit(10)
                .map(e -> new PairMetric(e.getKey(), e.getValue()[0], e.getValue()[1]))
                .toList();

        List<ProtocolMetric> protocolDist = protos.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue()[0], a.getValue()[0]))
                .map(e -> new ProtocolMetric(e.getKey(), e.getValue()[0], e.getValue()[1]))
                .toList();

        List<PortMetric> topPorts = ports.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .limit(10)
                .map(e -> new PortMetric(e.getKey(), e.getValue()))
                .toList();

        List<DeniedSourceMetric> topDenied = deniedSources.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .limit(10)
                .map(e -> new DeniedSourceMetric(e.getKey(), e.getValue()))
                .toList();

        List<TimelinePoint> timeline = hasBytes
                ? bytesByHour.entrySet().stream().map(e -> new TimelinePoint(e.getKey(), e.getValue())).toList()
                : null;

        List<Finding> unusual = findingRepository.findAll().stream()
                .filter(f -> Set.of("INTR-004", "ANOM-003", "INTR-006").contains(f.getRuleId()))
                .limit(20)
                .toList();

        return new NetworkSummary(
                totalFlows,
                hasBytes ? sumBytes : null,
                hasPackets ? sumPackets : null,
                allowed,
                denied,
                hasBytes ? topTalkers : null,
                hasBytes ? topPairs : null,
                protocolDist,
                topPorts,
                topDenied,
                timeline,
                unusual
        );
    }

    private static String normalizeProtocol(String p) {
        return switch (p.trim()) {
            case "1" -> "ICMP";
            case "6" -> "TCP";
            case "17" -> "UDP";
            default -> p.toUpperCase();
        };
    }

    public record TalkerMetric(String sourceIp, long bytes, long flows) {}
    public record PairMetric(String pair, long bytes, long flows) {}
    public record ProtocolMetric(String protocol, long flows, long bytes) {}
    public record PortMetric(int port, long flows) {}
    public record DeniedSourceMetric(String sourceIp, long deniedCount) {}
    public record TimelinePoint(String hour, long bytes) {}

    public record NetworkSummary(
            long totalFlows,
            Long totalBytes,
            Long totalPackets,
            long allowedCount,
            long deniedCount,
            List<TalkerMetric> topTalkers,
            List<PairMetric> topPairs,
            List<ProtocolMetric> protocolDistribution,
            List<PortMetric> topDestPorts,
            List<DeniedSourceMetric> topDeniedSources,
            List<TimelinePoint> bytesPerHour,
            List<Finding> unusualPatterns
    ) {}

    @RestController
    @RequestMapping("/api/network")
    public static class NetworkController {

        private final NetworkAnalysisService networkAnalysisService;

        public NetworkController(NetworkAnalysisService networkAnalysisService) {
            this.networkAnalysisService = networkAnalysisService;
        }

        @GetMapping("/summary")
        public ResponseEntity<NetworkSummary> getSummary(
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
}
