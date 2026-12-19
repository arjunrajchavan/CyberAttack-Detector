package com.threattrace.backend.incident.service;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.correlation.entity.IncidentAlert;
import com.threattrace.backend.correlation.repository.IncidentAlertRepository;
import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.correlation.service.CorrelationService;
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
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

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

        return new IncidentDetail(
                incident.getId(), incident.getRunId(), incident.getTitle(),
                incident.getRiskScore(), incident.getSeverity(), incident.getStatus(),
                incident.getPrimaryUser(), incident.getPrimaryIp(),
                incident.getFirstSeen(), incident.getLastSeen(),
                incident.getAlertCount(), incident.getStageCount(),
                stages,
                timeline(alerts),
                correlationService.breakdown(alerts, stages.size(),
                        incident.getAnomalyScore(), incident.getAnomalySource(), reasons),
                actions,
                incident.getAnalystNotes() == null ? "" : incident.getAnalystNotes()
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

        Map<String, GraphResponse.Node> nodes = new LinkedHashMap<>();
        List<GraphResponse.Edge> edges = new ArrayList<>();

        for (Alert a : alerts) {

            String ip = a.getSourceIp() == null ? null : "ip:" + a.getSourceIp();
            String user = a.getUsername() == null ? null : "user:" + a.getUsername();

            if (ip != null) {
                nodes.putIfAbsent(ip, new GraphResponse.Node(ip, "IP", a.getSourceIp(), incident.getRiskScore()));
            }
            if (user != null) {
                nodes.putIfAbsent(user, new GraphResponse.Node(user, "USER", a.getUsername(), incident.getRiskScore()));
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
                GraphResponse.Node old = nodes.get(host);
                if (old == null || old.risk() < hostRisk) {
                    nodes.put(host, new GraphResponse.Node(host, "HOST", hostName, hostRisk));
                }
            }

            // A successful login links the IP to the user; other alerts link
            // the IP (or the user) to every host they touched.
            if ("INITIAL_ACCESS".equals(a.getStage()) && ip != null && user != null) {
                edges.add(edge(edges.size(), ip, user, a));
            } else {
                String source = ip != null ? ip : user;
                if (source != null) {
                    for (String hostName : hostNames) {
                        edges.add(edge(edges.size(), source, "host:" + hostName, a));
                    }
                }
            }
        }

        return new GraphResponse(new ArrayList<>(nodes.values()), edges);
    }

    private GraphResponse.Edge edge(int index, String source, String target, Alert a) {
        return new GraphResponse.Edge("e" + (index + 1), source, target,
                a.getRuleName(), a.getStage(), a.getEventTime(), true);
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
        alerts.sort(Comparator.comparing(Alert::getEventTime));
        return alerts;
    }

    private List<TimelineEntry> timeline(List<Alert> alerts) {
        return alerts.stream().map(a -> new TimelineEntry(
                a.getEventTime(), a.getStage(), a.getMitreTag(), a.getRuleName(),
                a.getSeverity(), a.getTitle(), a.getDescription(),
                a.getUsername(), a.getSourceIp(), a.getHost(), 1)).toList();
    }
}
