package com.cloudsec.monitor.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app")
public record AppProperties(
        String name,
        String version,
        Upload upload,
        Detection detection,
        Alerts alerts,
        Response response,
        Bootstrap bootstrap,
        Llm llm,
        Aws aws
) {
    public record Upload(long maxBytes, int maxRecords) {}
    public record Detection(boolean autoRunAfterUpload) {}
    public record Alerts(String minSeverity) {}
    public record Response(boolean safeTestMode) {}
    public record Bootstrap(Admin admin) {
        public record Admin(String username, String email, String password) {}
    }
    public record Llm(String provider, String apiKey, String model, String baseUrl) {}
    public record Aws(boolean enabled, String region, String profile) {}
}
