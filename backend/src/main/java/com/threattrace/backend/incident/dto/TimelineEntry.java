package com.threattrace.backend.incident.dto;

import java.time.Instant;
import java.util.List;

public record TimelineEntry(
        String id,
        Instant timestamp,
        String stage,
        String source,
        String mitreTag,
        String ruleName,
        String severity,
        String title,
        String description,
        String username,
        String sourceIp,
        String host,
        int count,
        String stageId,
        List<String> relatedAlertIds
) {}
