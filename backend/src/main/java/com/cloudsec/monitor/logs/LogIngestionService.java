package com.cloudsec.monitor.logs;

import com.cloudsec.monitor.audit.AuditLog.AuditService;
import com.cloudsec.monitor.common.CommonUtils.HashUtils;
import com.cloudsec.monitor.common.CommonUtils.SafeText;
import com.cloudsec.monitor.common.DomainEnums.*;
import com.cloudsec.monitor.common.GlobalExceptionHandler.PageResponse;
import com.cloudsec.monitor.config.AppConfig.AppProperties;
import com.cloudsec.monitor.logs.LogDtos.CloudLogDetailDto;
import com.cloudsec.monitor.logs.LogDtos.CloudLogDto;
import com.cloudsec.monitor.logs.LogDtos.UploadResponse;
import com.cloudsec.monitor.logs.LogParsers.CloudTrailParser;
import com.cloudsec.monitor.logs.LogParsers.EventMapper;
import com.cloudsec.monitor.logs.LogParsers.ParsedLogRecord;
import com.cloudsec.monitor.logs.LogParsers.VpcFlowParser;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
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
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
public class LogIngestionService {

    private final LogUploadRepository logUploadRepository;
    private final CloudLogRepository cloudLogRepository;
    private final AuditService auditService;
    private final AppProperties appProperties;
    private final CloudTrailParser cloudTrailParser;
    private final VpcFlowParser vpcFlowParser;
    private final EventMapper eventMapper;

    public LogIngestionService(LogUploadRepository logUploadRepository,
                               CloudLogRepository cloudLogRepository,
                               AuditService auditService,
                               AppProperties appProperties,
                               CloudTrailParser cloudTrailParser,
                               VpcFlowParser vpcFlowParser,
                               EventMapper eventMapper) {
        this.logUploadRepository = logUploadRepository;
        this.cloudLogRepository = cloudLogRepository;
        this.auditService = auditService;
        this.appProperties = appProperties;
        this.cloudTrailParser = cloudTrailParser;
        this.vpcFlowParser = vpcFlowParser;
        this.eventMapper = eventMapper;
    }

    @Transactional
    public UploadResponse processUpload(MultipartFile file, String sourceType, String username) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "File is empty or missing");
        }

        long maxBytes = appProperties.upload().maxBytes();
        if (file.getSize() > maxBytes) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE,
                    "Upload exceeds maximum allowable size of " + maxBytes + " bytes");
        }

        String originalFilename = SafeText.sanitise(file.getOriginalFilename());
        String lowerFilename = originalFilename.toLowerCase();
        if (!lowerFilename.endsWith(".json") && !lowerFilename.endsWith(".jsonl") && !lowerFilename.endsWith(".csv")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Unsupported file extension. Allowed extensions are .json, .jsonl, .csv");
        }

        String normalizedSourceType = sourceType != null ? sourceType.trim().toUpperCase() : "";
        if (!"CLOUDTRAIL".equals(normalizedSourceType) && !"VPC_FLOW".equals(normalizedSourceType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Invalid sourceType. Must be CLOUDTRAIL or VPC_FLOW");
        }

        byte[] bytes;
        try {
            bytes = file.getBytes();
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Failed to read upload stream", e);
        }

        String fileSha256 = HashUtils.sha256(new String(bytes, StandardCharsets.UTF_8));
        int maxRecords = appProperties.upload().maxRecords();

        CloudTrailParser.ParseResult parseResult = "CLOUDTRAIL".equals(normalizedSourceType)
                ? cloudTrailParser.parse(bytes)
                : vpcFlowParser.parse(bytes);

        List<ParsedLogRecord> parsedRecords = parseResult.records();
        List<String> errors = parseResult.errors();

        int rejectedCount = errors.size();
        int totalRows = parsedRecords.size() + rejectedCount;

        if (totalRows == 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "File contains no recognizable log records");
        }

        if (totalRows > maxRecords) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Total records (" + totalRows + ") exceed maximum limit of " + maxRecords);
        }

        if (((double) rejectedCount / totalRows) > 0.20) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Row rejection rate exceeded 20% error budget (" + rejectedCount + " rejected out of " + totalRows + " total)");
        }

        LogUpload upload = new LogUpload();
        upload.setFilename(originalFilename);
        upload.setSourceType(normalizedSourceType);
        upload.setFormat(lowerFilename.endsWith(".csv") ? "CSV" : (lowerFilename.endsWith(".jsonl") ? "JSONL" : "JSON"));
        upload.setProvenance(Provenance.SAMPLE);
        upload.setSha256(fileSha256);
        upload.setSizeBytes(file.getSize());
        upload.setTotalRecords(totalRows);
        upload.setRejected(rejectedCount);
        upload.setUploadedBy(username != null ? username : "system");
        upload.setUploadedAt(Instant.now());
        logUploadRepository.save(upload);

        int duplicateCount = 0;
        List<CloudLog> toSave = new ArrayList<>();
        Set<String> seenHashes = new HashSet<>();

        for (ParsedLogRecord rec : parsedRecords) {
            CloudLog log = eventMapper.map(rec, upload.getId(), Provenance.SAMPLE);
            String hash = log.getDedupeHash();
            if (seenHashes.contains(hash) || cloudLogRepository.existsByDedupeHash(hash)) {
                duplicateCount++;
                continue;
            }
            seenHashes.add(hash);
            toSave.add(log);
        }

        if (!toSave.isEmpty()) {
            cloudLogRepository.saveAll(toSave);
        }

        int acceptedCount = toSave.size();
        upload.setAccepted(acceptedCount);
        upload.setDuplicates(duplicateCount);
        logUploadRepository.save(upload);

        auditService.record(username != null ? username : "system", "LOG_UPLOAD", "log_upload", upload.getId(),
                "Uploaded " + acceptedCount + " records from " + originalFilename);

        List<String> reportedErrors = errors.size() > 20 ? errors.subList(0, 20) : errors;
        return new UploadResponse(upload.getId(), acceptedCount, rejectedCount, duplicateCount, reportedErrors, "SAMPLE");
    }

    @Transactional(readOnly = true)
    public PageResponse<CloudLogDto> getLogs(
            Instant from,
            Instant to,
            String sourceType,
            EventCategory category,
            Severity severity,
            Outcome outcome,
            String sourceIp,
            String actor,
            Provenance provenance,
            String q,
            int page,
            int size
    ) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "eventTime", "id"));

        Page<CloudLog> result = cloudLogRepository.findAll(
                LogSpecs.filter(from, to, sourceType, category, severity, outcome, sourceIp, actor, provenance, q),
                pageable
        );

        return PageResponse.from(result.map(CloudLogDto::from));
    }

    @Transactional(readOnly = true)
    public CloudLogDetailDto getLogById(Long id) {
        CloudLog log = cloudLogRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Log entry not found"));
        return CloudLogDetailDto.from(log);
    }

    @Transactional(readOnly = true)
    public List<LogUpload> getUploads() {
        return logUploadRepository.findAll(Sort.by(Sort.Direction.DESC, "uploadedAt", "id"));
    }

    public static final class LogSpecs {
        private LogSpecs() {}

        public static Specification<CloudLog> filter(
                Instant from,
                Instant to,
                String sourceType,
                EventCategory category,
                Severity severity,
                Outcome outcome,
                String sourceIp,
                String actor,
                Provenance provenance,
                String q
        ) {
            return (root, query, cb) -> {
                List<Predicate> predicates = new ArrayList<>();

                if (from != null) {
                    predicates.add(cb.greaterThanOrEqualTo(root.get("eventTime"), from));
                }
                if (to != null) {
                    predicates.add(cb.lessThanOrEqualTo(root.get("eventTime"), to));
                }
                if (sourceType != null && !sourceType.isBlank()) {
                    predicates.add(cb.equal(cb.upper(root.get("sourceType")), sourceType.trim().toUpperCase()));
                }
                if (category != null) {
                    predicates.add(cb.equal(root.get("eventCategory"), category));
                }
                if (severity != null) {
                    predicates.add(cb.equal(root.get("severity"), severity));
                }
                if (outcome != null) {
                    predicates.add(cb.equal(root.get("outcome"), outcome));
                }
                if (sourceIp != null && !sourceIp.isBlank()) {
                    predicates.add(cb.equal(root.get("sourceIp"), sourceIp.trim()));
                }
                if (actor != null && !actor.isBlank()) {
                    predicates.add(cb.equal(cb.lower(root.get("actor")), actor.trim().toLowerCase()));
                }
                if (provenance != null) {
                    predicates.add(cb.equal(root.get("provenance"), provenance));
                }
                if (q != null && !q.isBlank()) {
                    String pattern = "%" + escapeLike(q.trim().toLowerCase()) + "%";
                    Predicate match = cb.or(
                            cb.like(cb.lower(root.get("eventName")), pattern, '\\'),
                            cb.like(cb.lower(root.get("eventSource")), pattern, '\\'),
                            cb.like(cb.lower(root.get("actor")), pattern, '\\'),
                            cb.like(cb.lower(root.get("sourceIp")), pattern, '\\'),
                            cb.like(cb.lower(root.get("destIp")), pattern, '\\'),
                            cb.like(cb.lower(root.get("resource")), pattern, '\\'),
                            cb.like(cb.lower(root.get("errorCode")), pattern, '\\')
                    );
                    predicates.add(match);
                }

                return cb.and(predicates.toArray(new Predicate[0]));
            };
        }

        public static String escapeLike(String input) {
            return input
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_");
        }
    }

    @RestController
    @RequestMapping("/api/logs")
    public static class LogController {

        private final LogIngestionService logIngestionService;

        public LogController(LogIngestionService logIngestionService) {
            this.logIngestionService = logIngestionService;
        }

        @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
        @PreAuthorize("hasRole('ADMIN')")
        public ResponseEntity<UploadResponse> uploadLogs(
                @RequestParam("file") MultipartFile file,
                @RequestParam("sourceType") String sourceType,
                Principal principal) {
            String username = principal != null ? principal.getName() : "anonymous";
            UploadResponse response = logIngestionService.processUpload(file, sourceType, username);
            return ResponseEntity.ok(response);
        }

        @GetMapping
        public ResponseEntity<PageResponse<CloudLogDto>> getLogs(
                @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
                @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
                @RequestParam(required = false) String sourceType,
                @RequestParam(required = false) EventCategory category,
                @RequestParam(required = false) Severity severity,
                @RequestParam(required = false) Outcome outcome,
                @RequestParam(required = false) String sourceIp,
                @RequestParam(required = false) String actor,
                @RequestParam(required = false) Provenance provenance,
                @RequestParam(required = false) String q,
                @RequestParam(defaultValue = "0") int page,
                @RequestParam(defaultValue = "20") int size
        ) {
            page = Math.max(0, page);
            size = Math.min(Math.max(1, size), 100);
            return ResponseEntity.ok(logIngestionService.getLogs(
                    from, to, sourceType, category, severity, outcome, sourceIp, actor, provenance, q, page, size
            ));
        }

        @GetMapping("/{id}")
        public ResponseEntity<CloudLogDetailDto> getLogById(@PathVariable Long id) {
            return ResponseEntity.ok(logIngestionService.getLogById(id));
        }

        @GetMapping("/uploads")
        public ResponseEntity<List<LogUpload>> getUploads() {
            return ResponseEntity.ok(logIngestionService.getUploads());
        }
    }
}
