package com.cloudsec.monitor.cspm;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.cloudsec.monitor.config.AppConfig.AppProperties;
import com.cloudsec.monitor.cspm.checks.CspmChecks.CspmCheck;
import com.cloudsec.monitor.findings.Finding;
import com.cloudsec.monitor.findings.FindingRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Instant;
import java.util.*;

@Service
public class CspmService {

    private final ConfigResourceRepository configResourceRepository;
    private final FindingRepository findingRepository;
    private final List<CspmCheck> checks;
    private final AuditService auditService;
    private final AppProperties appProperties;
    private final ObjectMapper objectMapper;

    public CspmService(ConfigResourceRepository configResourceRepository,
                       FindingRepository findingRepository,
                       List<CspmCheck> checks,
                       AuditService auditService,
                       AppProperties appProperties,
                       ObjectMapper objectMapper) {
        this.configResourceRepository = configResourceRepository;
        this.findingRepository = findingRepository;
        this.checks = checks;
        this.auditService = auditService;
        this.appProperties = appProperties;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public Map<String, Object> uploadResources(MultipartFile file, String username) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Config file is empty or missing");
        }
        if (file.getSize() > appProperties.upload().maxBytes()) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE, "Config file exceeds maximum size");
        }
        String filename = SafeText.sanitise(file.getOriginalFilename()).toLowerCase();
        if (!filename.endsWith(".json")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Config upload must be a .json file");
        }

        JsonNode root;
        try {
            String content = new String(file.getBytes(), StandardCharsets.UTF_8);
            root = objectMapper.readTree(content);
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Malformed config JSON");
        }

        JsonNode resourcesNode = root.get("resources");
        if (resourcesNode == null || !resourcesNode.isArray() || resourcesNode.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Config JSON must contain a non-empty 'resources' array");
        }

        int upserted = 0;
        for (JsonNode item : resourcesNode) {
            String resourceId = textOrNull(item, "resourceId");
            String resourceType = textOrNull(item, "resourceType");
            String name = textOrNull(item, "name");
            String region = textOrNull(item, "region");
            JsonNode configNode = item.get("config");

            if (resourceId == null || resourceType == null || configNode == null || !configNode.isObject()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Each resource must include resourceId, resourceType, and config object");
            }

            ConfigResource entity = configResourceRepository
                    .findByResourceIdAndProvenance(resourceId, Provenance.SAMPLE)
                    .orElseGet(ConfigResource::new);

            entity.setResourceId(resourceId);
            entity.setResourceType(resourceType.toUpperCase());
            entity.setName(name != null ? name : resourceId);
            entity.setRegion(region != null ? region : "us-east-1");
            entity.setConfigJson(configNode.toString());
            entity.setProvenance(Provenance.SAMPLE);
            if (entity.getCreatedAt() == null) {
                entity.setCreatedAt(Instant.now());
            }

            configResourceRepository.save(entity);
            upserted++;
        }

        auditService.record(username != null ? username : "system", "CSPM_CONFIG_UPLOAD", "config_resource", null,
                "Uploaded/updated " + upserted + " SAMPLE config resources");

        return Map.of("resourcesUpserted", upserted, "provenance", "SAMPLE");
    }

    @Transactional(readOnly = true)
    public List<ConfigResource> getResources() {
        return configResourceRepository.findAll();
    }

    @Transactional
    public ScanSummary runScan(String username) {
        List<ConfigResource> resources = configResourceRepository.findAll();
        Set<String> reproducedKeys = new HashSet<>();
        int created = 0;
        int updated = 0;

        for (ConfigResource resource : resources) {
            JsonNode config;
            try {
                config = objectMapper.readTree(resource.getConfigJson());
            } catch (Exception e) {
                continue;
            }

            for (CspmCheck check : checks) {
                List<Finding> evaluated = check.evaluate(resource, config);
                for (Finding candidate : evaluated) {
                    reproducedKeys.add(candidate.getDedupeKey());
                    Optional<Finding> existingOpt = findingRepository.findByDedupeKey(candidate.getDedupeKey());
                    if (existingOpt.isPresent()) {
                        Finding existing = existingOpt.get();
                        existing.setTitle(candidate.getTitle());
                        existing.setSeverity(candidate.getSeverity());
                        existing.setObservedValue(candidate.getObservedValue());
                        existing.setThresholdValue(candidate.getThresholdValue());
                        existing.setEvidenceJson(candidate.getEvidenceJson());
                        existing.setExplanation(candidate.getExplanation());
                        existing.setRecommendedAction(candidate.getRecommendedAction());
                        existing.setLastSeen(Instant.now());
                        existing.setUpdatedAt(Instant.now());
                        existing.setActive(true);
                        findingRepository.save(existing);
                        updated++;
                    } else {
                        findingRepository.save(candidate);
                        created++;
                    }
                }
            }
        }

        // Flip active=false on previously active CSPM findings that were not reproduced
        int resolved = 0;
        List<Finding> activeCspm = findingRepository.findByCategoryAndActiveTrue("CSPM");
        for (Finding f : activeCspm) {
            if (!reproducedKeys.contains(f.getDedupeKey())) {
                f.setActive(false);
                f.setUpdatedAt(Instant.now());
                findingRepository.save(f);
                resolved++;
            }
        }

        auditService.record(username != null ? username : "system", "CSPM_SCAN", "finding", null,
                "Scanned " + resources.size() + " resources: created=" + created + ", updated=" + updated + ", resolved=" + resolved);

        return new ScanSummary(resources.size(), reproducedKeys.size(), created, updated, resolved, "SAMPLE");
    }

    @Transactional(readOnly = true)
    public List<Finding> getCspmFindings(Boolean activeOnly) {
        if (Boolean.TRUE.equals(activeOnly)) {
            return findingRepository.findByCategoryAndActiveTrue("CSPM");
        }
        return findingRepository.findByCategoryOrderByCreatedAtDesc("CSPM");
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode child = node.get(field);
        if (child == null || child.isNull()) return null;
        String t = child.asText();
        return (t == null || t.isBlank()) ? null : t.trim();
    }

    public record ScanSummary(
            int resourcesScanned,
            int activeFindings,
            int created,
            int updated,
            int resolved,
            String provenance
    ) {}

    @RestController
    @RequestMapping("/api/cspm")
    public static class CspmController {

        private final CspmService cspmService;

        public CspmController(CspmService cspmService) {
            this.cspmService = cspmService;
        }

        @PostMapping(value = "/resources/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<Map<String, Object>> uploadResources(
                @RequestParam("file") MultipartFile file,
                Principal principal) {
            String username = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(cspmService.uploadResources(file, username));
        }

        @GetMapping("/resources")
        public ResponseEntity<List<ConfigResource>> getResources() {
            return ResponseEntity.ok(cspmService.getResources());
        }

        @PostMapping("/scan")
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<ScanSummary> runScan(Principal principal) {
            String username = principal != null ? principal.getName() : "anonymous";
            return ResponseEntity.ok(cspmService.runScan(username));
        }

        @GetMapping("/findings")
        public ResponseEntity<List<Finding>> getCspmFindings(
                @RequestParam(required = false) Boolean active) {
            return ResponseEntity.ok(cspmService.getCspmFindings(active));
        }
    }
}
