package com.threattrace.backend.incident.dto;

import com.threattrace.backend.correlation.service.CorrelationService.ScoreBreakdown;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record IncidentDetail(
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
        int stageCount,
        List<String> stages,
        List<TimelineEntry> timeline,
        ScoreBreakdown scoreBreakdown,
        List<ActionItem> actions,
        String analystNotes
) {}
