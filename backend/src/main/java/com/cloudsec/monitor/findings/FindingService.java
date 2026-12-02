package com.cloudsec.monitor.findings;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import com.cloudsec.monitor.common.DomainEnums.Severity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Service
public class FindingService {

    private final FindingRepository findingRepository;

    public FindingService(FindingRepository findingRepository) {
        this.findingRepository = findingRepository;
    }

    @Transactional(readOnly = true)
    public Page<Finding> getFindings(
            String category, String severity, String ruleId, String entity,
            Boolean active, String provenance, Instant from, Instant to, String q,
            int page, int size, String sort) {

        if (size < 1 || size > 200) size = 50;
        if (page < 0) page = 0;

        Sort.Direction dir = Sort.Direction.DESC;
        String sortField = "firstSeen";
        if (sort != null) {
            if (sort.startsWith("-")) {
                dir = Sort.Direction.DESC;
                sortField = sort.substring(1);
            } else {
                dir = Sort.Direction.ASC;
                sortField = sort;
            }
        }
        // Whitelist sort fields
        if (!List.of("firstSeen", "lastSeen", "severity", "category", "ruleId", "createdAt").contains(sortField)) {
            sortField = "firstSeen";
        }

        Pageable pageable = PageRequest.of(page, size, dir, sortField);

        Specification<Finding> spec = Specification.where(FindingSpecs.category(category))
                .and(FindingSpecs.severity(severity))
                .and(FindingSpecs.ruleId(ruleId))
                .and(FindingSpecs.entityKey(entity))
                .and(FindingSpecs.active(active))
                .and(FindingSpecs.provenance(provenance))
                .and(FindingSpecs.from(from))
                .and(FindingSpecs.to(to))
                .and(FindingSpecs.titleSearch(q));

        return findingRepository.findAll(spec, pageable);
    }

    @Transactional(readOnly = true)
    public Finding getFindingById(Long id) {
        return findingRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found"));
    }

    public static final class FindingSpecs {
        private FindingSpecs() {}

        public static Specification<Finding> category(String cat) {
            return (root, q, cb) -> cat == null ? cb.conjunction()
                    : cb.equal(cb.lower(root.get("category")), cat.toLowerCase());
        }

        public static Specification<Finding> severity(String sev) {
            if (sev == null) return (r, q, cb) -> cb.conjunction();
            try {
                Severity s = Severity.valueOf(sev.toUpperCase());
                return (root, q, cb) -> cb.equal(root.get("severity"), s);
            } catch (IllegalArgumentException e) {
                return (r, q, cb) -> cb.disjunction();
            }
        }

        public static Specification<Finding> ruleId(String ruleId) {
            return (root, q, cb) -> ruleId == null ? cb.conjunction()
                    : cb.equal(cb.lower(root.get("ruleId")), ruleId.toLowerCase());
        }

        public static Specification<Finding> entityKey(String entity) {
            if (entity == null) return (r, q, cb) -> cb.conjunction();
            String pat = "%" + entity.replace("%", "\\%").replace("_", "\\_") + "%";
            return (root, q, cb) -> cb.like(cb.lower(root.get("entityKey")), pat.toLowerCase(), '\\');
        }

        public static Specification<Finding> active(Boolean active) {
            return (root, q, cb) -> active == null ? cb.conjunction()
                    : cb.equal(root.get("active"), active);
        }

        public static Specification<Finding> provenance(String prov) {
            if (prov == null) return (r, q, cb) -> cb.conjunction();
            try {
                Provenance p = Provenance.valueOf(prov.toUpperCase());
                return (root, q, cb) -> cb.equal(root.get("provenance"), p);
            } catch (IllegalArgumentException e) {
                return (r, q, cb) -> cb.disjunction();
            }
        }

        public static Specification<Finding> from(Instant from) {
            return (root, q, cb) -> from == null ? cb.conjunction()
                    : cb.greaterThanOrEqualTo(root.get("firstSeen"), from);
        }

        public static Specification<Finding> to(Instant to) {
            return (root, q, cb) -> to == null ? cb.conjunction()
                    : cb.lessThanOrEqualTo(root.get("firstSeen"), to);
        }

        public static Specification<Finding> titleSearch(String q) {
            if (q == null || q.isBlank()) return (r, query, cb) -> cb.conjunction();
            String pat = "%" + q.replace("%", "\\%").replace("_", "\\_") + "%";
            return (root, query, cb) -> cb.like(cb.lower(root.get("title")), pat.toLowerCase(), '\\');
        }
    }

    @RestController
    @RequestMapping("/api/findings")
    public static class FindingController {

        private final FindingService findingService;

        public FindingController(FindingService findingService) {
            this.findingService = findingService;
        }

        @GetMapping
        public ResponseEntity<Map<String, Object>> getFindings(
                @RequestParam(required = false) String category,
                @RequestParam(required = false) String severity,
                @RequestParam(required = false) String ruleId,
                @RequestParam(required = false) String entity,
                @RequestParam(required = false) Boolean active,
                @RequestParam(required = false) String provenance,
                @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
                @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
                @RequestParam(required = false) String q,
                @RequestParam(defaultValue = "0") int page,
                @RequestParam(defaultValue = "50") int size,
                @RequestParam(required = false) String sort
        ) {
            Page<Finding> result = findingService.getFindings(
                    category, severity, ruleId, entity, active, provenance, from, to, q, page, size, sort);

            return ResponseEntity.ok(Map.of(
                    "content", result.getContent(),
                    "page", result.getNumber(),
                    "size", result.getSize(),
                    "totalElements", result.getTotalElements(),
                    "totalPages", result.getTotalPages()
            ));
        }

        @GetMapping("/{id}")
        public ResponseEntity<Finding> getFindingById(@PathVariable Long id) {
            return ResponseEntity.ok(findingService.getFindingById(id));
        }
    }
}
