package com.threattrace.backend.stats.dto;

import java.util.List;

public record StatsResponse(
        String runId,
        long events,
        long normalizedEvents,
        long correlatedEvents,
        int alerts,
        int incidents,
        int activeIncidents,
        int criticalIncidents,
        Integer highestRisk,
        List<RiskyEntity> topRisky,
        List<RuleCount> alertsByRule,
        List<SeverityCount> alertsBySeverity
) {

    public record RiskyEntity(String name, String type, int score) {}

    public record RuleCount(String ruleName, long count) {}

    public record SeverityCount(String severity, long count) {}
}
