package com.cloudsec.monitor.detection;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "detection_runs")
public class DetectionRun {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    @Column(nullable = false, length = 20)
    private String status;

    @Column(length = 100)
    private String scope;

    @Column(name = "triggered_by", length = 100)
    private String triggeredBy;

    @Column(name = "logs_scanned")
    private long logsScanned;

    @Column(name = "findings_created")
    private int findingsCreated;

    @Column(name = "findings_updated")
    private int findingsUpdated;

    @Column(name = "events_created")
    private int eventsCreated;

    @Column(name = "alerts_created")
    private int alertsCreated;

    @Column(name = "error_message", length = 500)
    private String errorMessage;

    public DetectionRun() {}

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getTriggeredBy() { return triggeredBy; }
    public void setTriggeredBy(String triggeredBy) { this.triggeredBy = triggeredBy; }
    public long getLogsScanned() { return logsScanned; }
    public void setLogsScanned(long logsScanned) { this.logsScanned = logsScanned; }
    public int getFindingsCreated() { return findingsCreated; }
    public void setFindingsCreated(int findingsCreated) { this.findingsCreated = findingsCreated; }
    public int getFindingsUpdated() { return findingsUpdated; }
    public void setFindingsUpdated(int findingsUpdated) { this.findingsUpdated = findingsUpdated; }
    public int getEventsCreated() { return eventsCreated; }
    public void setEventsCreated(int eventsCreated) { this.eventsCreated = eventsCreated; }
    public int getAlertsCreated() { return alertsCreated; }
    public void setAlertsCreated(int alertsCreated) { this.alertsCreated = alertsCreated; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
}
