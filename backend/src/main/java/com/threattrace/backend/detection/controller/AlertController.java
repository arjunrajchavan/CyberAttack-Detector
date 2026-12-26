package com.threattrace.backend.detection.controller;

import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.repository.AlertRepository;
import org.springframework.data.domain.Sort;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/alerts")
public class AlertController {

    private final AlertRepository alertRepository;

    public AlertController(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    // GET /api/v1/alerts?runId=...&severity=HIGH   (both optional, oldest event first)
    @GetMapping
    public List<Alert> getAlerts(
            @RequestParam(required = false) String runId,
            @RequestParam(required = false) String severity
    ) {

        List<Alert> alerts = (runId != null && !runId.isBlank())
                ? alertRepository.findByRunIdOrderByEventTimeAsc(runId)
                : alertRepository.findAll(Sort.by(Sort.Direction.ASC, "eventTime"));

        if (severity != null && !severity.isBlank()) {
            String wanted = severity.trim();
            return alerts.stream()
                    .filter(a -> wanted.equalsIgnoreCase(a.getSeverity()))
                    .toList();
        }

        return alerts;
    }
}
