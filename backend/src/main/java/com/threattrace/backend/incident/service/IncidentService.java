package com.threattrace.backend.incident.service;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.correlation.entity.IncidentAlert;
import com.threattrace.backend.correlation.repository.IncidentAlertRepository;
import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.correlation.service.CorrelationService;
import com.threattrace.backend.detection.dto.AlertResponse;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.repository.AlertRepository;
import com.threattrace.backend.incident.dto.ActionItem;
import com.threattrace.backend.incident.dto.GraphResponse;
import com.threattrace.backend.incident.dto.IncidentDetail;
import com.threattrace.backend.incident.dto.IncidentSummary;
import com.threattrace.backend.incident.dto.IncidentUpdateRequest;
import com.threattrace.backend.incident.dto.TimelineEntry;
import com.threattrace.backend.response.repository.IncidentActionRepository;
import com.threattrace.backend.response.service.ActionService;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.nio.charset.StandardCharsets;

@Service
public class IncidentService {

    private static final Set<String> STATUSES =
            Set.of("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE");

    private final IncidentRepository incidentRepository;
    private final IncidentAlertRepository incidentAlertRepository;
    private final IncidentActionRepository incidentActionRepository;
    private final AlertRepository alertRepository;
    private final CorrelationService correlationService;

    public IncidentService(IncidentRepository incidentRepository,
                           IncidentAlertRepository incidentAlertRepository,
                           IncidentActionRepository incidentActionRepository,
                           AlertRepository alertRepository,
                           CorrelationService correlationService) {
        this.incidentRepository = incidentRepository;
        this.incidentAlertRepository = incidentAlertRepository;
        this.incidentActionRepository = incidentActionRepository;
        this.alertRepository = alertRepository;
        this.correlationService = correlationService;
    }

    // ---------- list ----------

    @Transactional(readOnly = true)
    public List<IncidentSummary> list(String runId) {

        List<Incident> incidents = (runId == null || runId.isBlank())
                ? incidentRepository.findAllByOrderByRiskScoreDesc()
                : incidentRepository.findByRunIdOrderByRiskScoreDesc(runId);

        return incidents.stream().map(this::summary).toList();
    }

    // ---------- detail ----------

    @Transactional(readOnly = true)
    public IncidentDetail detail(UUID id) {

        Incident incident = find(id);
        List<Alert> alerts = alertsOf(incident);

        List<String> stages = incident.getStages() == null || incident.getStages().isBlank()
                ? List.of()
                : List.of(incident.getStages().split(","));

        List<String> reasons = incident.getAnomalyReasons() == null || incident.getAnomalyReasons().isBlank()
                ? List.of()
                : Arrays.stream(incident.getAnomalyReasons().split(" \\| ")).toList();

        List<ActionItem> actions = incidentActionRepository
                .findByIncidentIdOrderByPositionAsc(incident.getId())
                .stream().map(ActionService::toItem).toList();

        Double confidence = incident.getCorrelationConfidence();
        if (confidence == null && !alerts.isEmpty()) {
            confidence = correlationService.computeCorrelationConfidence(
                    alerts, incident.getPrimaryUser(), incident.getPrimaryIp(), stages.size());
        }

        return new IncidentDetail(
                incident.getId(), incident.getRunId(), incident.getTitle(),
                incident.getRiskScore(), incident.getSeverity(), incident.getStatus(),
                incident.getPrimaryUser(), incident.getPrimaryIp(),
                incident.getFirstSeen(), incident.getLastSeen(),
                incident.getAlertCount(), incident.getStageCount(),
                stageEntries(stages, alerts),
                timeline(alerts, stages),
                correlationService.breakdown(alerts, stages.size(),
                        incident.getAnomalyScore(), incident.getAnomalySource(), reasons),
                actions,
                incident.getAnalystNotes() == null ? "" : incident.getAnalystNotes(),
                affectedAssets(alerts),
                confidence
        );
    }

    // ---------- update (status / notes) ----------

    @Transactional
    public IncidentDetail update(UUID id, IncidentUpdateRequest request) {

        Incident incident = find(id);

        if (request.status() != null) {
            String status = request.status().trim().toUpperCase();
            if (!STATUSES.contains(status)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "status must be one of " + STATUSES);
            }
            incident.setStatus(status);
        }

        if (request.analystNotes() != null) {
            incident.setAnalystNotes(request.analystNotes());
        }

        incidentRepository.save(incident);
        return detail(id);
    }

    // ---------- graph ----------

    @Transactional(readOnly = true)
    public GraphResponse graph(UUID id) {

        Incident incident = find(id);
        List<Alert> alerts = alertsOf(incident);
        List<String> stages = incident.getStages() == null || incident.getStages().isBlank()
                ? List.of()
                : List.of(incident.getStages().split(","));
        Map<String, String> stageIds = stageIds(stages);

        Map<String, GraphResponse.Node> nodes = new LinkedHashMap<>();
        Map<String, Set<String>> nodeStageIds = new LinkedHashMap<>();
        Map<String, Set<String>> nodeAlertIds = new LinkedHashMap<>();
        List<GraphResponse.Edge> edges = new ArrayList<>();

        for (Alert a : alerts) {
            String stageId = stageIds.get(a.getStage());
            String alertId = a.getId() == null ? null : a.getId().toString();

            String ip = a.getSourceIp() == null ? null : "ip:" + a.getSourceIp();
            String user = a.getUsername() == null ? null : "user:" + a.getUsername();

            if (ip != null) {
                addNode(nodes, nodeStageIds, nodeAlertIds, ip, "IP", a.getSourceIp(),
                        incident.getRiskScore(), stageId, alertId);
            }
            if (user != null) {
                addNode(nodes, nodeStageIds, nodeAlertIds, user, "USER", a.getUsername(),
                        incident.getRiskScore(), stageId, alertId);
            }

            // Hosts of this alert: all of them for lateral movement, otherwise the one host.
            List<String> hostNames = new ArrayList<>();
            if (a.getHosts() != null && !a.getHosts().isBlank()) {
                hostNames.addAll(Arrays.stream(a.getHosts().split(",")).map(String::trim).filter(h -> !h.isEmpty()).toList());
            } else if (a.getHost() != null) {
                hostNames.add(a.getHost());
            }

            for (String hostName : hostNames) {
                String host = "host:" + hostName;
                int hostRisk = (int) Math.round(Math.min(1.0,
                        CorrelationService.severityWeight(a.getSeverity())
                                * CorrelationService.assetCriticality(hostName)) * 100);
                addNode(nodes, nodeStageIds, nodeAlertIds, host, "HOST", hostName,
                        hostRisk, stageId, alertId);
            }

            // A successful login links the IP to the user; other alerts link
            // the IP (or the user) to every host they touched.
            if ("INITIAL_ACCESS".equals(a.getStage()) && ip != null && user != null) {
                edges.add(edge(edges.size(), ip, user, a, stageId));
            } else {
                String source = ip != null ? ip : user;
                if (source != null) {
                    for (String hostName : hostNames) {
                        edges.add(edge(edges.size(), source, "host:" + hostName, a, stageId));
                    }
                }
            }
        }

        List<GraphResponse.Node> linkedNodes = nodes.values().stream()
                .map(node -> new GraphResponse.Node(
                        node.id(),
                        node.type(),
                        node.label(),
                        node.risk(),
                        List.copyOf(nodeStageIds.getOrDefault(node.id(), Set.of())),
                        List.copyOf(nodeAlertIds.getOrDefault(node.id(), Set.of()))
                ))
                .toList();
        return new GraphResponse(linkedNodes, edges);
    }

    private static void addNode(Map<String, GraphResponse.Node> nodes,
                                Map<String, Set<String>> nodeStageIds,
                                Map<String, Set<String>> nodeAlertIds,
                                String id, String type, String label, int risk,
                                String stageId, String alertId) {
        GraphResponse.Node previous = nodes.get(id);
        if (previous == null || previous.risk() < risk) {
            nodes.put(id, new GraphResponse.Node(id, type, label, risk, List.of(), List.of()));
        }
        if (stageId != null) {
            nodeStageIds.computeIfAbsent(id, ignored -> new LinkedHashSet<>()).add(stageId);
        }
        if (alertId != null) {
            nodeAlertIds.computeIfAbsent(id, ignored -> new LinkedHashSet<>()).add(alertId);
        }
    }

    private GraphResponse.Edge edge(int index, String source, String target, Alert a, String stageId) {
        return new GraphResponse.Edge("e" + (index + 1), source, target,
                a.getRuleName(), a.getStage(), a.getEventTime(), true, stageId,
                a.getId() == null ? null : a.getId().toString());
    }

    // ---------- helpers ----------

    private Incident find(UUID id) {
        return incidentRepository.findById(id).orElseThrow(() ->
                new ResponseStatusException(HttpStatus.NOT_FOUND, "Incident not found: " + id));
    }

    private IncidentSummary summary(Incident i) {
        return new IncidentSummary(
                i.getId(), i.getRunId(), i.getTitle(), i.getRiskScore(), i.getSeverity(),
                i.getStatus(), i.getPrimaryUser(), i.getPrimaryIp(),
                i.getFirstSeen(), i.getLastSeen(), i.getAlertCount(), i.getStageCount());
    }

    private List<Alert> alertsOf(Incident incident) {

        List<UUID> alertIds = incidentAlertRepository.findByIncidentId(incident.getId())
                .stream().map(IncidentAlert::getAlertId).toList();

        List<Alert> alerts = new ArrayList<>(alertRepository.findAllById(alertIds));
        alerts.sort(timelineComparator());
        return alerts;
    }

    private List<String> affectedAssets(List<Alert> alerts) {
        Set<String> assets = new LinkedHashSet<>();
        for (Alert alert : alerts) {
            addAsset(assets, alert.getHost());
            if (alert.getHosts() != null) {
                Arrays.stream(alert.getHosts().split(","))
                        .forEach(host -> addAsset(assets, host));
            }
        }
        return List.copyOf(assets);
    }

    private static void addAsset(Set<String> assets, String host) {
        if (host != null && !host.isBlank()) {
            assets.add(host.trim());
        }
    }

    static Comparator<Alert> timelineComparator() {
        return Comparator.comparing(
                Alert::getEventTime,
                Comparator.nullsLast(Comparator.naturalOrder()));
    }

    private List<TimelineEntry> timeline(List<Alert> alerts, List<String> stages) {
        List<TimelineEntry> entries = new ArrayList<>();
        Map<String, String> stageIds = stageIds(stages);
        for (Alert a : alerts) {
            String id = a.getId() == null
                    ? deterministicTimelineId(a)
                    : a.getId().toString();
            entries.add(new TimelineEntry(
                    id, a.getEventTime(), a.getStage(),
                    AlertResponse.sourceForRule(a.getRuleName()),
                    a.getMitreTag(), a.getRuleName(),
                    a.getSeverity(), a.getTitle(), a.getDescription(),
                    a.getUsername(), a.getSourceIp(), a.getHost(), 1,
                    stageIds.get(a.getStage()),
                    a.getId() == null ? List.of() : List.of(a.getId().toString())));
        }
        return entries;
    }

    private static Map<String, String> stageIds(List<String> stages) {
        Map<String, String> ids = new LinkedHashMap<>();
        for (int index = 0; index < stages.size(); index++) {
            ids.put(stages.get(index).trim(),
                    String.format(java.util.Locale.ROOT, "%02d", index + 1));
        }
        return ids;
    }

    static String deterministicTimelineId(Alert alert) {
        String canonical = String.join("|",
                valueOrEmpty(alert.getEventTime()),
                valueOrEmpty(alert.getStage()),
                valueOrEmpty(alert.getRuleName()),
                valueOrEmpty(alert.getSeverity()),
                valueOrEmpty(alert.getTitle()),
                valueOrEmpty(alert.getDescription()),
                valueOrEmpty(alert.getUsername()),
                valueOrEmpty(alert.getSourceIp()),
                valueOrEmpty(alert.getHost()));
        return "timeline-" + UUID.nameUUIDFromBytes(
                canonical.getBytes(StandardCharsets.UTF_8));
    }

    private static String valueOrEmpty(Object value) {
        return value == null ? "" : value.toString();
    }

    private List<IncidentDetail.StageEntry> stageEntries(List<String> stages, List<Alert> alerts) {
        List<IncidentDetail.StageEntry> entries = new ArrayList<>();
        for (int index = 0; index < stages.size(); index++) {
            String stageName = stages.get(index).trim();
            List<Alert> stageAlerts = alerts.stream()
                    .filter(a -> stageName.equals(a.getStage()))
                    .toList();

            List<String> mitreIds = stageAlerts.stream()
                    .map(Alert::getMitreTag)
                    .filter(tag -> tag != null && !tag.isBlank())
                    .distinct()
                    .toList();
            List<String> alertIds = stageAlerts.stream()
                    .map(Alert::getId)
                    .filter(java.util.Objects::nonNull)
                    .map(UUID::toString)
                    .distinct()
                    .toList();
            java.time.Instant timestamp = stageAlerts.stream()
                    .map(Alert::getEventTime)
                    .filter(java.util.Objects::nonNull)
                    .min(java.time.Instant::compareTo)
                    .orElse(null);

            String host = stageAlerts.stream()
                    .map(Alert::getHost)
                    .filter(value -> value != null && !value.isBlank())
                    .findFirst()
                    .orElse(null);
            String detail = stageAlerts.stream()
                    .map(Alert::getDescription)
                    .filter(value -> value != null && !value.isBlank())
                    .findFirst()
                    .orElse(null);

            Integer stageRisk = stageAlerts.stream()
                    .map(Alert::getSeverity)
                    .map(AlertResponse::riskForSeverity)
                    .max(Integer::compareTo)
                    .orElse(null);
            String stageSource = stageAlerts.stream()
                    .map(a -> AlertResponse.sourceForRule(a.getRuleName()))
                    .filter(value -> value != null && !value.isBlank())
                    .findFirst()
                    .orElse(null);

            entries.add(new IncidentDetail.StageEntry(
                    String.format(java.util.Locale.ROOT, "%02d", index + 1),
                    stageName,
                    stageAlerts.isEmpty() ? "Unavailable" : "Observed",
                    stageRisk,
                    stageSource,
                    host,
                    timestamp,
                    detail,
                    mitreIds,
                    alertIds
            ));
        }
        return entries;
    }
}
