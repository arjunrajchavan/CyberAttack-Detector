package com.threattrace.backend.incident.dto;

import java.time.Instant;
import java.util.UUID;

public record IncidentSummary(
        UUID id,
        String runId,
        String title,
        int riskScore,
        String severity,
        String status,
        String primaryUser,
        String primaryIp,
        Instant firstSeen,
        Instant lastSeen,
        int alertCount,
        int stageCount
) {}
