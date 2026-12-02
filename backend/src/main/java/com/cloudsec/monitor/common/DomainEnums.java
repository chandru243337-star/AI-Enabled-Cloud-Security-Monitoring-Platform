package com.cloudsec.monitor.common;

public final class DomainEnums {
    private DomainEnums() {}

    public enum AlertStatus {
        NEW,
        ACKNOWLEDGED,
        IN_PROGRESS,
        RESOLVED,
        FALSE_POSITIVE
    }

    public enum EventCategory {
        AUTHENTICATION,
        AUTHORIZATION,
        IAM_CHANGE,
        CONFIG_CHANGE,
        DATA_ACCESS,
        NETWORK_FLOW,
        RESOURCE_MGMT,
        OTHER
    }

    public enum IncidentStatus {
        OPEN,
        INVESTIGATING,
        CONTAINED,
        RESOLVED,
        CLOSED
    }

    public enum Outcome {
        SUCCESS,
        FAILURE,
        ALLOWED,
        DENIED,
        UNKNOWN
    }

    public enum Provenance {
        SAMPLE,
        AWS
    }

    public enum Severity {
        INFO,
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    /**
     * Supported log source types. GUARDDUTY is reserved for future extension (no parser in prototype).
     */
    public enum SourceType {
        CLOUDTRAIL,
        VPC_FLOW,
        GUARDDUTY,
        CONFIG
    }
}
