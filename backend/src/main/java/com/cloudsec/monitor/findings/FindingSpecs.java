package com.cloudsec.monitor.findings;

import com.cloudsec.monitor.common.Provenance;
import com.cloudsec.monitor.common.Severity;
import org.springframework.data.jpa.domain.Specification;

import java.time.Instant;

/**
 * JPA Specifications for filtering the findings table.
 * Supports: category, severity, ruleId, entityKey, active, provenance, from, to, q (title search).
 */
public class FindingSpecs {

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
            return (r, q, cb) -> cb.disjunction(); // no match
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
