package com.threattrace.backend.incident.dto;

import java.time.Instant;

public record TimelineEntry(
        Instant time,
        String stage,
        String mitreTag,
        String ruleName,
        String severity,
        String title,
        String description,
        String username,
        String sourceIp,
        String host,
        int count
) {}
