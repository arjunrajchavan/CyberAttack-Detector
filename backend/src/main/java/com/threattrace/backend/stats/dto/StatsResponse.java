package com.threattrace.backend.stats.dto;

import java.util.List;

public record StatsResponse(
        String runId,
        long events,
        int alerts,
        int incidents,
        int criticalIncidents,
        List<RiskyEntity> topRisky,
        List<RuleCount> alertsByRule,
        List<SeverityCount> alertsBySeverity
) {

    public record RiskyEntity(String name, String type, int score) {}

    public record RuleCount(String ruleName, long count) {}

    public record SeverityCount(String severity, long count) {}
}
