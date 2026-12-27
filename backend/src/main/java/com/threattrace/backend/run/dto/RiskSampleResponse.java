package com.threattrace.backend.run.dto;

import java.time.Instant;

public record RiskSampleResponse(
        String runId,
        Instant observedAt,
        Integer riskScore,
        String anomalySource,
        int incidentCount
) {}
