package com.threattrace.backend.stats.service;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.repository.AlertRepository;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import com.threattrace.backend.run.service.RunService;
import com.threattrace.backend.stats.dto.StatsResponse;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class StatsService {

    private static final int TOP_RISKY = 5;

    private final SecurityEventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final IncidentRepository incidentRepository;
    private final RunService runService;

    public StatsService(SecurityEventRepository eventRepository,
                        AlertRepository alertRepository,
                        IncidentRepository incidentRepository,
                        RunService runService) {
        this.eventRepository = eventRepository;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.runService = runService;
    }

    /** runId is optional: when missing, the most recent run is used. */
    public StatsResponse stats(String runId) {

        String run = (runId == null || runId.isBlank())
                ? runService.latest().map(r -> r.getRunId()).orElse(null)
                : runId;

        if (run == null) {
            return new StatsResponse(null, 0, 0, 0, 0, 0, 0, 0, null, List.of(), List.of(), List.of());
        }

        long events = eventRepository.countByRunId(run);
        List<Alert> alerts = alertRepository.findByRunId(run);
        List<Incident> incidents = incidentRepository.findByRunIdOrderByRiskScoreDesc(run);
        long correlatedEvents = countCorrelatedEvents(run, incidents);
        int activeIncidents = (int) incidents.stream()
                .filter(i -> "OPEN".equalsIgnoreCase(i.getStatus())
                        || "INVESTIGATING".equalsIgnoreCase(i.getStatus()))
                .count();
        Integer highestRisk = incidents.isEmpty() ? null : incidents.get(0).getRiskScore();

        return new StatsResponse(
                run,
                events,
                events,
                correlatedEvents,
                alerts.size(),
                incidents.size(),
                activeIncidents,
                (int) incidents.stream().filter(i -> "CRITICAL".equals(i.getSeverity())).count(),
                highestRisk,
                topRisky(incidents),
                countBy(alerts, Alert::getRuleName).entrySet().stream()
                        .map(e -> new StatsResponse.RuleCount(e.getKey(), e.getValue())).toList(),
                countBy(alerts, Alert::getSeverity).entrySet().stream()
                        .map(e -> new StatsResponse.SeverityCount(e.getKey(), e.getValue())).toList()
        );
    }

    /**
     * Counts distinct events in the run that belong to any incident's primary user or primary IP
     * inside that incident's [firstSeen, lastSeen] window.
     */
    private long countCorrelatedEvents(String runId, List<Incident> incidents) {
        if (incidents.isEmpty()) {
            return 0;
        }
        List<SecurityEvent> runEvents = eventRepository.findByRunId(runId, Sort.unsorted());
        long count = 0;
        for (SecurityEvent event : runEvents) {
            if (event.getTimestamp() == null) {
                continue;
            }
            for (Incident incident : incidents) {
                if (incident.getFirstSeen() == null || incident.getLastSeen() == null) {
                    continue;
                }
                boolean inWindow = !event.getTimestamp().isBefore(incident.getFirstSeen())
                        && !event.getTimestamp().isAfter(incident.getLastSeen());
                if (!inWindow) {
                    continue;
                }
                boolean matchesUser = incident.getPrimaryUser() != null
                        && incident.getPrimaryUser().equals(event.getUser());
                boolean matchesIp = incident.getPrimaryIp() != null
                        && incident.getPrimaryIp().equals(event.getSrcIp());
                if (matchesUser || matchesIp) {
                    count++;
                    break;
                }
            }
        }
        return count;
    }

    // A user or an IP is as risky as the riskiest incident it appears in.
    private List<StatsResponse.RiskyEntity> topRisky(List<Incident> incidents) {

        Map<String, StatsResponse.RiskyEntity> best = new LinkedHashMap<>();

        for (Incident i : incidents) {
            offer(best, i.getPrimaryUser(), "USER", i.getRiskScore());
            offer(best, i.getPrimaryIp(), "IP", i.getRiskScore());
        }

        List<StatsResponse.RiskyEntity> out = new ArrayList<>(best.values());
        out.sort(Comparator.comparingInt(StatsResponse.RiskyEntity::score).reversed()
                .thenComparing(StatsResponse.RiskyEntity::name));

        return out.size() > TOP_RISKY ? new ArrayList<>(out.subList(0, TOP_RISKY)) : out;
    }

    private void offer(Map<String, StatsResponse.RiskyEntity> best, String name, String type, int score) {
        if (name == null || name.isBlank()) {
            return;
        }
        String key = type + ":" + name;
        StatsResponse.RiskyEntity old = best.get(key);
        if (old == null || old.score() < score) {
            best.put(key, new StatsResponse.RiskyEntity(name, type, score));
        }
    }

    // value -> count, biggest first
    private Map<String, Long> countBy(List<Alert> alerts, Function<Alert, String> key) {
        return alerts.stream()
                .map(key)
                .filter(v -> v != null)
                .collect(Collectors.groupingBy(v -> v, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed()
                        .thenComparing(Map.Entry.comparingByKey()))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue,
                        (a, b) -> a, LinkedHashMap::new));
    }
}
