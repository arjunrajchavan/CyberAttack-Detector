package com.threattrace.backend.detection.controller;

import com.threattrace.backend.correlation.entity.IncidentAlert;
import com.threattrace.backend.correlation.repository.IncidentAlertRepository;
import com.threattrace.backend.detection.dto.AlertResponse;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.repository.AlertRepository;
import org.springframework.data.domain.Sort;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/alerts")
public class AlertController {

    private final AlertRepository alertRepository;
    private final IncidentAlertRepository incidentAlertRepository;

    public AlertController(AlertRepository alertRepository, IncidentAlertRepository incidentAlertRepository) {
        this.alertRepository = alertRepository;
        this.incidentAlertRepository = incidentAlertRepository;
    }

    // GET /api/v1/alerts?runId=...&severity=HIGH   (both optional, oldest event first)
    @GetMapping
    public List<AlertResponse> getAlerts(
            @RequestParam(required = false) String runId,
            @RequestParam(required = false) String severity
    ) {

        List<Alert> alerts = (runId != null && !runId.isBlank())
                ? alertRepository.findByRunIdOrderByEventTimeAsc(runId)
                : alertRepository.findAll(Sort.by(Sort.Direction.ASC, "eventTime"));

        List<IncidentAlert> links = runId != null && !runId.isBlank()
                ? incidentAlertRepository.findByRunId(runId)
                : incidentAlertRepository.findAll();
        Map<UUID, UUID> incidentByAlertId = links.stream().collect(Collectors.toMap(
                IncidentAlert::getAlertId,
                IncidentAlert::getIncidentId,
                (first, ignored) -> first
        ));

        String wantedSeverity = severity == null || severity.isBlank() ? null : severity.trim();
        return alerts.stream()
                .filter(alert -> wantedSeverity == null || wantedSeverity.equalsIgnoreCase(alert.getSeverity()))
                .map(alert -> AlertResponse.from(alert, incidentByAlertId.get(alert.getId())))
                .toList();
    }
}
