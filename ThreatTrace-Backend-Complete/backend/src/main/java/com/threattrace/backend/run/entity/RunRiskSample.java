package com.threattrace.backend.run.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "run_risk_samples", indexes = {
        @Index(name = "idx_risk_sample_run_time", columnList = "run_id, observed_at")
})
public class RunRiskSample {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "run_id", nullable = false, length = 100)
    private String runId;

    @Column(name = "observed_at", nullable = false)
    private Instant observedAt;

    private Integer riskScore;

    @Column(nullable = false, length = 20)
    private String anomalySource;

    @Column(nullable = false)
    private int incidentCount;

    protected RunRiskSample() {}

    public RunRiskSample(String runId, Instant observedAt, Integer riskScore,
                         String anomalySource, int incidentCount) {
        this.runId = runId;
        this.observedAt = observedAt;
        this.riskScore = riskScore;
        this.anomalySource = anomalySource;
        this.incidentCount = incidentCount;
    }

    public UUID getId() { return id; }
    public String getRunId() { return runId; }
    public Instant getObservedAt() { return observedAt; }
    public Integer getRiskScore() { return riskScore; }
    public String getAnomalySource() { return anomalySource; }
    public int getIncidentCount() { return incidentCount; }
}
