package com.threattrace.backend.correlation.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

// Join table: which alerts belong to which incident (keeps Alert unchanged).
@Entity
@Table(name = "incident_alerts")
public class IncidentAlert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private UUID incidentId;
    private UUID alertId;
    private String runId;

    public IncidentAlert() {}

    public IncidentAlert(UUID incidentId, UUID alertId, String runId) {
        this.incidentId = incidentId;
        this.alertId = alertId;
        this.runId = runId;
    }

    public Long getId() { return id; }
    public UUID getIncidentId() { return incidentId; }
    public UUID getAlertId() { return alertId; }
    public String getRunId() { return runId; }
}
