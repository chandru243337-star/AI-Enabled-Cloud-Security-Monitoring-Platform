package com.cloudsec.monitor.correlation;

import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
public class CorrelationService {

    private static final int DEFAULT_PROXIMITY_MINUTES = 30;

    private final FindingRepository findingRepository;
    private final SecurityEventRepository eventRepository;

    public CorrelationService(FindingRepository findingRepository,
                              SecurityEventRepository eventRepository) {
        this.findingRepository = findingRepository;
        this.eventRepository = eventRepository;
    }

    @Transactional
    public int correlateAll() {
        int createdOrUpdated = 0;
        createdOrUpdated += correlateDetectionFindings(DEFAULT_PROXIMITY_MINUTES);
        createdOrUpdated += correlateCspmFindings();
        return createdOrUpdated;
    }

    @Transactional
    public int correlateDetectionFindings(int proximityMinutes) {
        List<Finding> allActive = findingRepository.findAll().stream()
                .filter(f -> f.isActive() && !"CSPM".equalsIgnoreCase(f.getCategory()))
                .toList();
        if (allActive.isEmpty()) return 0;

        Set<String> highCspmResources = new HashSet<>();
        for (Finding cspm : findingRepository.findByCategoryAndActiveTrue("CSPM")) {
            if (cspm.getSeverity().ordinal() >= Severity.HIGH.ordinal() && cspm.getEntityKey() != null) {
                highCspmResources.add(cspm.getEntityKey());
            }
        }

        int n = allActive.size();
        int[] parent = new int[n];
        for (int i = 0; i < n; i++) parent[i] = i;

        List<Set<String>> keySets = new ArrayList<>(n);
        Map<String, List<Integer>> keyIndex = new HashMap<>();
        for (int i = 0; i < n; i++) {
            Set<String> keys = extractKeys(allActive.get(i));
            keySets.add(keys);
            for (String k : keys) {
                keyIndex.computeIfAbsent(k, key -> new ArrayList<>()).add(i);
            }
        }

        Duration prox = Duration.ofMinutes(proximityMinutes);
        for (Map.Entry<String, List<Integer>> entry : keyIndex.entrySet()) {
            List<Integer> indices = entry.getValue();
            for (int a = 0; a < indices.size(); a++) {
                int i = indices.get(a);
                for (int b = a + 1; b < indices.size(); b++) {
                    int j = indices.get(b);
                    if (find(parent, i) != find(parent, j)
                            && withinProximity(allActive.get(i), allActive.get(j), prox)) {
                        union(parent, i, j);
                    }
                }
            }
        }

        Map<Integer, List<Finding>> groups = new LinkedHashMap<>();
        for (int i = 0; i < n; i++) {
            groups.computeIfAbsent(find(parent, i), k -> new ArrayList<>()).add(allActive.get(i));
        }

        Set<String> producedDedupeKeys = new HashSet<>();
        int count = 0;
        for (List<Finding> group : groups.values()) {
            String dedupe = upsertEventForGroup(group, highCspmResources, false);
            producedDedupeKeys.add(dedupe);
            count++;
        }

        // Clean up orphaned detection SecurityEvents whose dedupe keys are no longer produced
        List<SecurityEvent> existingEvents = eventRepository.findAll();
        for (SecurityEvent ev : existingEvents) {
            if (ev.getDedupeKey() != null && !producedDedupeKeys.contains(ev.getDedupeKey())) {
                // If this was a detection-related event (all its findings unlinked or no longer active)
                List<Finding> linked = findingRepository.findAll().stream()
                        .filter(f -> ev.getId().equals(f.getSecurityEventId()) && f.isActive())
                        .toList();
                if (linked.isEmpty()) {
                    eventRepository.delete(ev);
                }
            }
        }

        return count;
    }

    @Transactional
    public int correlateCspmFindings() {
        List<Finding> activeCspm = findingRepository.findByCategoryAndActiveTrue("CSPM");
        if (activeCspm.isEmpty()) return 0;

        Map<String, List<Finding>> byResource = new LinkedHashMap<>();
        for (Finding f : activeCspm) {
            String key = f.getEntityKey() != null ? f.getEntityKey() : "resource:unknown";
            byResource.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }

        int count = 0;
        for (List<Finding> group : byResource.values()) {
            upsertEventForGroup(group, Set.of(), true);
            count++;
        }
        return count;
    }

    private String upsertEventForGroup(List<Finding> group, Set<String> highCspmResources, boolean isCspm) {
        Instant minFirst = group.stream().map(Finding::getFirstSeen).min(Instant::compareTo).orElse(Instant.now());
        Instant maxLast = group.stream().map(Finding::getLastSeen).max(Instant::compareTo).orElse(Instant.now());

        // Primary entity = key shared by most members
        Map<String, Integer> keyFreq = new LinkedHashMap<>();
        for (Finding f : group) {
            for (String k : extractKeys(f)) {
                keyFreq.merge(k, 1, Integer::sum);
            }
        }
        String primaryEntity = keyFreq.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse(group.get(0).getEntityKey() != null ? group.get(0).getEntityKey() : "unknown");

        Set<String> ruleIds = new TreeSet<>();
        Severity highest = Severity.INFO;
        boolean hasHighCspm = false;
        List<String> memberKeys = new ArrayList<>();

        for (Finding f : group) {
            ruleIds.add(f.getRuleId());
            if (f.getSeverity().ordinal() > highest.ordinal()) {
                highest = f.getSeverity();
            }
            if (!isCspm) {
                for (String k : extractKeys(f)) {
                    if (highCspmResources.contains(k)) {
                        hasHighCspm = true;
                        break;
                    }
                }
            }
            memberKeys.add(f.getDedupeKey());
        }
        Collections.sort(memberKeys);

        Severity effective = isCspm
                ? highest
                : SeverityModel.calculate(highest, ruleIds.size(), hasHighCspm).severity();

        String title = group.size() == 1
                ? group.get(0).getTitle()
                : String.format("Multiple signals for %s (%d rules)", primaryEntity, ruleIds.size());

        String dedupeKey = HashUtils.sha256(
                String.join(",", memberKeys) + "|" + primaryEntity + "|" + minFirst.truncatedTo(ChronoUnit.MINUTES));

        Provenance prov = group.get(0).getProvenance() != null ? group.get(0).getProvenance() : Provenance.SAMPLE;
        Instant now = Instant.now();

        SecurityEvent event = eventRepository.findByDedupeKey(dedupeKey).orElseGet(SecurityEvent::new);
        if (event.getId() == null) {
            event.setCreatedAt(now);
        }
        event.setTitle(title);
        event.setSeverity(effective);
        event.setEntityKey(primaryEntity);
        event.setWindowStart(minFirst);
        event.setWindowEnd(maxLast);
        event.setFindingCount(group.size());
        event.setRuleIdsCsv(String.join(",", ruleIds));
        event.setProvenance(prov);
        event.setDedupeKey(dedupeKey);
        event.setUpdatedAt(now);

        SecurityEvent saved = eventRepository.save(event);
        for (Finding f : group) {
            f.setSecurityEventId(saved.getId());
            findingRepository.save(f);
        }
        return dedupeKey;
    }

    @Transactional(readOnly = true)
    public List<SecurityEvent> getAllEvents() {
        return eventRepository.findAll();
    }

    @Transactional(readOnly = true)
    public SecurityEvent getEventById(Long id) {
        return eventRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Security event not found"));
    }

    private static Set<String> extractKeys(Finding f) {
        Set<String> keys = new LinkedHashSet<>();
        if (f.getEntityKey() != null && !f.getEntityKey().isBlank()) keys.add(f.getEntityKey().trim());
        if (f.getRelatedKeys() != null && !f.getRelatedKeys().isBlank()) {
            String raw = f.getRelatedKeys().trim();
            if (raw.startsWith("[")) {
                try {
                    List<String> list = new com.fasterxml.jackson.databind.ObjectMapper().readValue(
                            raw, new com.fasterxml.jackson.core.type.TypeReference<List<String>>() {});
                    for (String s : list) {
                        if (s != null && !s.isBlank()) keys.add(s.trim());
                    }
                } catch (Exception e) {
                    for (String s : raw.replace("[", "").replace("]", "").replace("\"", "").split(",")) {
                        if (!s.isBlank()) keys.add(s.trim());
                    }
                }
            } else {
                for (String s : raw.split(",")) {
                    if (!s.isBlank()) keys.add(s.trim());
                }
            }
        }
        return keys;
    }

    private static boolean sharesAnyKey(Set<String> a, Set<String> b) {
        for (String k : a) {
            if (b.contains(k)) return true;
        }
        return false;
    }

    private static boolean withinProximity(Finding a, Finding b, Duration prox) {
        Instant aStart = a.getFirstSeen();
        Instant aEnd = a.getLastSeen();
        Instant bStart = b.getFirstSeen();
        Instant bEnd = b.getLastSeen();
        if (aStart == null || aEnd == null || bStart == null || bEnd == null) return false;
        // Intervals overlap or are within prox of each other
        if (!aEnd.isBefore(bStart) && !bEnd.isBefore(aStart)) return true;
        if (aEnd.isBefore(bStart)) return Duration.between(aEnd, bStart).compareTo(prox) <= 0;
        return Duration.between(bEnd, aStart).compareTo(prox) <= 0;
    }

    private static int find(int[] parent, int i) {
        while (parent[i] != i) {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        return i;
    }

    private static void union(int[] parent, int a, int b) {
        int ra = find(parent, a);
        int rb = find(parent, b);
        if (ra != rb) parent[rb] = ra;
    }

    public static final class SeverityModel {
        private SeverityModel() {}

        public record Result(Severity severity, List<String> appliedRules) {}

        public static Result calculate(Severity highestMember, int distinctRuleCount, boolean hasHighCspmMatch) {
            List<String> applied = new ArrayList<>();
            Severity current = highestMember != null ? highestMember : Severity.INFO;
            applied.add("R1:base=" + current.name());

            if (distinctRuleCount >= 3) {
                current = escalate(current);
                applied.add("R2:distinctRules=" + distinctRuleCount + "->+1");
            }
            if (hasHighCspmMatch) {
                current = escalate(current);
                applied.add("R3:activeHighCspmMatch->+1");
            }
            return new Result(current, applied);
        }

        public static Severity escalate(Severity s) {
            return switch (s) {
                case INFO -> Severity.LOW;
                case LOW -> Severity.MEDIUM;
                case MEDIUM -> Severity.HIGH;
                case HIGH, CRITICAL -> Severity.CRITICAL;
            };
        }
    }

    @RestController
    @RequestMapping("/api/security-events")
    public static class SecurityEventController {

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
}
