package com.threattrace.backend.detection.dto;

import com.threattrace.backend.correlation.service.CorrelationService;
import com.threattrace.backend.detection.entity.Alert;

import java.time.Instant;
import java.util.UUID;

public record AlertResponse(
        UUID id,
        String title,
        String description,
        String ruleId,
        String ruleName,
        String severity,
        int risk,
        String status,
        String source,
        String sourceIp,
        String username,
        Instant detectedAt,
        Instant eventTime,
        String mitreTag,
        String stage,
        String host,
        String hosts,
        String runId,
        UUID incidentId
) {
    public static AlertResponse from(Alert alert, UUID incidentId) {
        return new AlertResponse(
                alert.getId(),
                alert.getTitle(),
                alert.getDescription(),
                alert.getRuleName(),
                alert.getRuleName(),
                alert.getSeverity(),
                riskForSeverity(alert.getSeverity()),
                incidentId != null ? "CORRELATED" : "OPEN",
                sourceForRule(alert.getRuleName()),
                alert.getSourceIp(),
                alert.getUsername(),
                alert.getDetectedAt(),
                alert.getEventTime(),
                alert.getMitreTag(),
                alert.getStage(),
                alert.getHost(),
                alert.getHosts(),
                alert.getRunId(),
                incidentId
        );
    }

    public static int riskForSeverity(String severity) {
        return (int) Math.round(CorrelationService.severityWeight(severity) * 100);
    }

    public static String sourceForRule(String ruleName) {
        if (ruleName == null) {
            return null;
        }
        return switch (ruleName.toUpperCase()) {
            case "WEB_SCAN" -> "WEB";
            case "BRUTE_FORCE", "LOGIN_AFTER_BRUTE_FORCE" -> "AUTH";
            case "ADMIN_GROUP_CHANGE" -> "CLOUD";
            case "BULK_DB_READ" -> "DATABASE";
            case "LATERAL_MOVEMENT", "SUSPICIOUS_PROCESS", "DATA_EXFILTRATION" -> "ENDPOINT";
            default -> null;
        };
    }
}
