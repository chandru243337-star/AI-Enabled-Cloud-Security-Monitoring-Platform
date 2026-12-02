package com.cloudsec.monitor.cspm;

import com.cloudsec.monitor.common.DomainEnums.Provenance;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "config_resources", uniqueConstraints = {
    @UniqueConstraint(name = "uk_config_res_id_provenance", columnNames = {"resource_id", "provenance"})
})
public class ConfigResource {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "resource_id", nullable = false, length = 255)
    private String resourceId;

    @Column(name = "resource_type", nullable = false, length = 100)
    private String resourceType;

    @Column(nullable = false, length = 255)
    private String name;

    @Column(length = 50)
    private String region;

    @Lob
    @Column(name = "config_json", columnDefinition = "LONGTEXT", nullable = false)
    private String configJson;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Provenance provenance;

    @Column(name = "upload_id")
    private Long uploadId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public ConfigResource() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getResourceId() { return resourceId; }
    public void setResourceId(String resourceId) { this.resourceId = resourceId; }
    public String getResourceType() { return resourceType; }
    public void setResourceType(String resourceType) { this.resourceType = resourceType; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getRegion() { return region; }
    public void setRegion(String region) { this.region = region; }
    public String getConfigJson() { return configJson; }
    public void setConfigJson(String configJson) { this.configJson = configJson; }
    public Provenance getProvenance() { return provenance; }
    public void setProvenance(Provenance provenance) { this.provenance = provenance; }
    public Long getUploadId() { return uploadId; }
    public void setUploadId(Long uploadId) { this.uploadId = uploadId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
