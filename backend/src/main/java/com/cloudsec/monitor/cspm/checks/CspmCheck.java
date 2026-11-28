package com.cloudsec.monitor.cspm.checks;

import com.cloudsec.monitor.cspm.ConfigResource;
import com.cloudsec.monitor.findings.Finding;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.List;

public interface CspmCheck {
    String ruleId();
    List<Finding> evaluate(ConfigResource resource, JsonNode config);
}
