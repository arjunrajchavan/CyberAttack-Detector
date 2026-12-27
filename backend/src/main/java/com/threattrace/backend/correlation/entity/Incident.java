package com.threattrace.backend.correlation.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "incidents")
public class Incident {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private String runId;

    @Column(length = 300)
    private String title;

    // LOW / MEDIUM / HIGH / CRITICAL (bucket of riskScore)
    private String severity;

    // 0-100
    private int riskScore;

    // OPEN / INVESTIGATING / RESOLVED / FALSE_POSITIVE
    private String status;

    private String primaryUser;
    private String primaryIp;

    private Instant firstSeen;
    private Instant lastSeen;

    private int alertCount;
    private int stageCount;

    // comma separated, kill-chain order, e.g. "RECONNAISSANCE,CREDENTIAL_ACCESS"
    @Column(length = 500)
    private String stages;

    @Column(length = 2000)
    private String analystNotes;

    // Highest anomaly score (0-1) of the entities in this incident, where it came from
    // (ML / FALLBACK / NONE) and the features that explain it (joined with " | ").
    private Double anomalyScore;

    @Column(length = 20)
    private String anomalySource;

    @Column(length = 1000)
    private String anomalyReasons;

    // 0-100 correlation confidence derived from entity overlap, temporal proximity, and stage coherence.
    private Double correlationConfidence;

    private Instant createdAt;

    @PrePersist
    void onCreate() {
        if (createdAt == null) {
            createdAt = Instant.now();
        }
        if (status == null) {
            status = "OPEN";
        }
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getRunId() { return runId; }
    public void setRunId(String runId) { this.runId = runId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getPrimaryUser() { return primaryUser; }
    public void setPrimaryUser(String primaryUser) { this.primaryUser = primaryUser; }
    public String getPrimaryIp() { return primaryIp; }
    public void setPrimaryIp(String primaryIp) { this.primaryIp = primaryIp; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public int getAlertCount() { return alertCount; }
    public void setAlertCount(int alertCount) { this.alertCount = alertCount; }
    public int getStageCount() { return stageCount; }
    public void setStageCount(int stageCount) { this.stageCount = stageCount; }
    public String getStages() { return stages; }
    public void setStages(String stages) { this.stages = stages; }
    public String getAnalystNotes() { return analystNotes; }
    public void setAnalystNotes(String analystNotes) { this.analystNotes = analystNotes; }
    public Double getAnomalyScore() { return anomalyScore; }
    public void setAnomalyScore(Double anomalyScore) { this.anomalyScore = anomalyScore; }
    public String getAnomalySource() { return anomalySource; }
    public void setAnomalySource(String anomalySource) { this.anomalySource = anomalySource; }
    public String getAnomalyReasons() { return anomalyReasons; }
    public void setAnomalyReasons(String anomalyReasons) { this.anomalyReasons = anomalyReasons; }
    public Double getCorrelationConfidence() { return correlationConfidence; }
    public void setCorrelationConfidence(Double correlationConfidence) { this.correlationConfidence = correlationConfidence; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
