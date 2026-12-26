package com.threattrace.backend.response.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

// A recommended response step for an incident. Status: RECOMMENDED -> APPROVED.
@Entity
@Table(name = "incident_actions")
public class IncidentAction {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private UUID incidentId;

    @Column(length = 100)
    private String runId;

    // Order inside the incident (0 = most urgent)
    private int position;

    @Column(length = 500)
    private String text;

    private String severity;

    private String status;

    private Instant approvedAt;

    private Instant createdAt;

    public IncidentAction() {}

    public IncidentAction(UUID incidentId, String runId, int position, String text, String severity) {
        this.incidentId = incidentId;
        this.runId = runId;
        this.position = position;
        this.text = text;
        this.severity = severity;
        this.status = "RECOMMENDED";
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getIncidentId() { return incidentId; }
    public String getRunId() { return runId; }
    public int getPosition() { return position; }
    public String getText() { return text; }
    public String getSeverity() { return severity; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getApprovedAt() { return approvedAt; }
    public void setApprovedAt(Instant approvedAt) { this.approvedAt = approvedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
