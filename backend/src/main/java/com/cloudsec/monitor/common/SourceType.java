package com.cloudsec.monitor.common;

/**
 * Supported log source types. GUARDDUTY is reserved for future extension (no parser in prototype).
 */
public enum SourceType {
    CLOUDTRAIL,
    VPC_FLOW,
    GUARDDUTY,
    CONFIG
}
