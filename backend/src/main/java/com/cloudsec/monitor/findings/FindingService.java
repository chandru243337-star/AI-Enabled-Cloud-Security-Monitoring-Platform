package com.cloudsec.monitor.findings;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;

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
}
