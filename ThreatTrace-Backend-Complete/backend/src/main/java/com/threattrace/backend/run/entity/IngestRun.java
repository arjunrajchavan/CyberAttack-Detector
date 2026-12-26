package com.threattrace.backend.run.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

// One row per ingest run (one POST /ingest/raw/batch). Lets the dashboard list runs cheaply.
@Entity
@Table(name = "ingest_runs")
public class IngestRun {

    @Id
    @Column(length = 100)
    private String runId;

    private long eventCount;
    private int skipped;
    private int alertCount;
    private int incidentCount;

    // Earliest and latest event time inside the run (from the logs themselves)
    private Instant firstEventTime;
    private Instant lastEventTime;

    // When the run was ingested
    private Instant createdAt;

    public String getRunId() { return runId; }
    public void setRunId(String runId) { this.runId = runId; }
    public long getEventCount() { return eventCount; }
    public void setEventCount(long eventCount) { this.eventCount = eventCount; }
    public int getSkipped() { return skipped; }
    public void setSkipped(int skipped) { this.skipped = skipped; }
    public int getAlertCount() { return alertCount; }
    public void setAlertCount(int alertCount) { this.alertCount = alertCount; }
    public int getIncidentCount() { return incidentCount; }
    public void setIncidentCount(int incidentCount) { this.incidentCount = incidentCount; }
    public Instant getFirstEventTime() { return firstEventTime; }
    public void setFirstEventTime(Instant firstEventTime) { this.firstEventTime = firstEventTime; }
    public Instant getLastEventTime() { return lastEventTime; }
    public void setLastEventTime(Instant lastEventTime) { this.lastEventTime = lastEventTime; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
