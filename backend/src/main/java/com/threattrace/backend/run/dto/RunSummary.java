package com.threattrace.backend.run.dto;

import java.time.Instant;

public record RunSummary(
        String runId,
        long events,
        int skipped,
        int alerts,
        int incidents,
        Instant firstSeen,
        Instant lastSeen,
        Instant ingestedAt
) {}
