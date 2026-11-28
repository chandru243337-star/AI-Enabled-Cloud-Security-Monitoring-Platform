package com.cloudsec.monitor.detection.rules;

import com.cloudsec.monitor.common.Severity;
import com.cloudsec.monitor.logs.CloudLog;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Immutable context passed to pure detection rules.
 */
public class RuleContext {
    private final String ruleId;
    private final String category;
    private final Severity baseSeverity;
    private final Map<String, Object> params;
    private final List<CloudLog> logs;

    public RuleContext(String ruleId, String category, Severity baseSeverity,
                       Map<String, Object> params, List<CloudLog> logs) {
        this.ruleId = ruleId;
        this.category = category;
        this.baseSeverity = baseSeverity;
        this.params = params != null ? params : Collections.emptyMap();
        this.logs = logs != null ? logs : Collections.emptyList();
    }

    public String getRuleId() { return ruleId; }
    public String getCategory() { return category; }
    public Severity getBaseSeverity() { return baseSeverity; }
    public Map<String, Object> getParams() { return params; }
    public List<CloudLog> getLogs() { return logs; }

    public int intParam(String key, int defaultVal) {
        Object v = params.get(key);
        if (v instanceof Number n) return n.intValue();
        if (v instanceof String s) {
            try { return Integer.parseInt(s); } catch (NumberFormatException ignored) {}
        }
        return defaultVal;
    }

    public long longParam(String key, long defaultVal) {
        Object v = params.get(key);
        if (v instanceof Number n) return n.longValue();
        if (v instanceof String s) {
            try { return Long.parseLong(s); } catch (NumberFormatException ignored) {}
        }
        return defaultVal;
    }

    public double doubleParam(String key, double defaultVal) {
        Object v = params.get(key);
        if (v instanceof Number n) return n.doubleValue();
        if (v instanceof String s) {
            try { return Double.parseDouble(s); } catch (NumberFormatException ignored) {}
        }
        return defaultVal;
    }

    public String stringParam(String key, String defaultVal) {
        Object v = params.get(key);
        return v != null ? v.toString() : defaultVal;
    }
}
