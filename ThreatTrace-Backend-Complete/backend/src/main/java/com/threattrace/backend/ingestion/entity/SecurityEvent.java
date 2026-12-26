
package com.threattrace.backend.ingestion.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "security_events",
        indexes = {
                @Index(
                        name = "idx_username_timestamp",
                        columnList = "username, timestamp"
                ),
                @Index(
                        name = "idx_src_ip_timestamp",
                        columnList = "src_ip, timestamp"
                ),
                @Index(
                        name = "idx_host_timestamp",
                        columnList = "host, timestamp"
                ),
                @Index(
                        name = "idx_run_id",
                        columnList = "run_id"
                )
        }
)
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false)
    private Instant timestamp;

    @Column(nullable = false)
    private String sourceType;

    private String host;

    @Column(name = "username")
    private String user;

    private String srcIp;
    private String dstIp;

    @Column(nullable = false)
    private String eventType;

    private String outcome;
    private String process;
    private String resource;

    private String httpMethod;
    private Integer statusCode;
    private Integer rowsCount;

    @Column(length = 5000)
    private String raw;

    private String mitreTag;
    private Double anomalyScore;

    @Column(length = 20)
    private String severity;

    @Column(nullable = false)
    private Instant ingestedAt;

    @Column(length = 100)
    private String runId;

    @PrePersist
    public void prePersist() {
        this.ingestedAt = Instant.now();
    }

    public UUID getId() {
        return id;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(Instant timestamp) {
        this.timestamp = timestamp;
    }

    public String getSourceType() {
        return sourceType;
    }

    public void setSourceType(String sourceType) {
        this.sourceType = sourceType;
    }

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }

    public String getUser() {
        return user;
    }

    public void setUser(String user) {
        this.user = user;
    }

    public String getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(String srcIp) {
        this.srcIp = srcIp;
    }

    public String getDstIp() {
        return dstIp;
    }

    public void setDstIp(String dstIp) {
        this.dstIp = dstIp;
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public String getOutcome() {
        return outcome;
    }

    public void setOutcome(String outcome) {
        this.outcome = outcome;
    }

    public String getProcess() {
        return process;
    }

    public void setProcess(String process) {
        this.process = process;
    }

    public String getResource() {
        return resource;
    }

    public void setResource(String resource) {
        this.resource = resource;
    }

    public String getHttpMethod() {
        return httpMethod;
    }

    public void setHttpMethod(String httpMethod) {
        this.httpMethod = httpMethod;
    }

    public Integer getStatusCode() {
        return statusCode;
    }

    public void setStatusCode(Integer statusCode) {
        this.statusCode = statusCode;
    }

    public Integer getRowsCount() {
        return rowsCount;
    }

    public void setRowsCount(Integer rowsCount) {
        this.rowsCount = rowsCount;
    }

    public String getRaw() {
        return raw;
    }

    public void setRaw(String raw) {
        this.raw = raw;
    }

    public String getMitreTag() {
        return mitreTag;
    }

    public void setMitreTag(String mitreTag) {
        this.mitreTag = mitreTag;
    }

    public Double getAnomalyScore() {
        return anomalyScore;
    }

    public void setAnomalyScore(Double anomalyScore) {
        this.anomalyScore = anomalyScore;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public Instant getIngestedAt() {
        return ingestedAt;
    }

    public String getRunId() {
        return runId;
    }

    public void setRunId(String runId) {
        this.runId = runId;
    }
}
