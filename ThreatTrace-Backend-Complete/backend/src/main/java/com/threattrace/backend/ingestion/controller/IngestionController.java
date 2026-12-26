package com.threattrace.backend.ingestion.controller;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.correlation.service.CorrelationService;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.service.RuleEngine;
import com.threattrace.backend.ingestion.dto.IngestEventRequest;
import com.threattrace.backend.ingestion.dto.RawLogBatchRequest;
import com.threattrace.backend.ingestion.dto.RawLogRequest;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.service.IngestionService;
import com.threattrace.backend.ml.AnomalyResult;
import com.threattrace.backend.ml.AnomalyService;
import com.threattrace.backend.normalizer.service.NormalizerService;
import com.threattrace.backend.run.service.RunService;

import jakarta.validation.Valid;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@RestController
@RequestMapping("/api/v1/ingest")
public class IngestionController {

    private static final Logger log = LoggerFactory.getLogger(IngestionController.class);

    private final IngestionService ingestionService;
    private final NormalizerService normalizerService;
    private final RuleEngine ruleEngine;
    private final AnomalyService anomalyService;
    private final CorrelationService correlationService;
    private final RunService runService;

    public IngestionController(
            IngestionService ingestionService,
            NormalizerService normalizerService,
            RuleEngine ruleEngine,
            AnomalyService anomalyService,
            CorrelationService correlationService,
            RunService runService
    ) {
        this.ingestionService = ingestionService;
        this.normalizerService = normalizerService;
        this.ruleEngine = ruleEngine;
        this.anomalyService = anomalyService;
        this.correlationService = correlationService;
        this.runService = runService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public SecurityEvent ingestEvent(@Valid @RequestBody IngestEventRequest request) {
        return ingestionService.ingestEvent(request);
    }

    @PostMapping("/raw")
    @ResponseStatus(HttpStatus.CREATED)
    public SecurityEvent ingestRawLog(@Valid @RequestBody RawLogRequest request) {

        SecurityEvent event = normalizerService.normalize(request.rawLog())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Unsupported or invalid raw log"));

        return ingestionService.saveNormalizedEvent(event);
    }

    /**
     * One request = one run. Pipeline: normalize -> save -> detect -> score -> correlate -> record the run.
     * Returns only counts; the dashboard reads alerts and incidents from the GET endpoints.
     */
    @PostMapping("/raw/batch")
    @ResponseStatus(HttpStatus.CREATED)
    public BatchIngestionResponse ingestRawLogs(@Valid @RequestBody RawLogBatchRequest request) {

        String runId = request.runId();

        NormalizerService.NormalizationResult normalized =
                normalizerService.normalizeBatch(request.rawLogs(), runId);

        List<SecurityEvent> savedEvents =
                ingestionService.saveAllNormalizedEvents(normalized.events());

        List<Alert> alerts = ruleEngine.evaluate(savedEvents);

        AnomalyResult anomaly = anomalyService.analyze(savedEvents);

        enrichEventsWithScores(savedEvents, alerts, anomaly);
        savedEvents = ingestionService.saveAllNormalizedEvents(savedEvents);

        List<Incident> incidents = correlationService.correlate(runId, alerts, anomaly);

        runService.record(runId, savedEvents, normalized.skipped());

        log.info("Run {}: {} lines, {} events stored, {} skipped, {} alerts, {} incidents",
                runId, request.rawLogs().size(), savedEvents.size(), normalized.skipped(),
                alerts.size(), incidents.size());

        return new BatchIngestionResponse(
                runId,
                savedEvents.size(),
                normalized.skipped(),
                alerts.size(),
                incidents.size()
        );
    }

    /**
     * Persists per-event anomaly score (0-100) and derived severity onto each SecurityEvent
     * using the run's ML/fallback entity scores and rule alerts.
     */
    static void enrichEventsWithScores(List<SecurityEvent> events,
                                       List<Alert> alerts,
                                       AnomalyResult anomaly) {
        java.util.Map<String, Integer> alertSeverityRankByEntity = new java.util.HashMap<>();
        for (Alert alert : alerts) {
            int rank = severityRank(alert.getSeverity());
            if (alert.getUsername() != null) {
                alertSeverityRankByEntity.merge("user:" + alert.getUsername(), rank, Math::max);
            }
            if (alert.getSourceIp() != null) {
                alertSeverityRankByEntity.merge("ip:" + alert.getSourceIp(), rank, Math::max);
            }
        }

        for (SecurityEvent event : events) {
            java.util.List<String> entities = new java.util.ArrayList<>(2);
            if (event.getUser() != null && !event.getUser().isBlank()) entities.add("user:" + event.getUser());
            if (event.getSrcIp() != null && !event.getSrcIp().isBlank()) entities.add("ip:" + event.getSrcIp());

            Double rawScore = anomaly != null ? anomaly.bestScore(entities) : null;
            if (rawScore != null) {
                event.setAnomalyScore((double) Math.round(Math.max(0.0, Math.min(1.0, rawScore)) * 100.0));
            } else if (event.getAnomalyScore() == null) {
                event.setAnomalyScore(0.0);
            }

            if (event.getSeverity() == null || event.getSeverity().isBlank()) {
                int eventRank = deriveEventSeverityRank(event, rawScore);
                event.setSeverity(severityLabel(eventRank));
            }
        }
    }

    public static int deriveEventSeverityRank(SecurityEvent event, Double anomalyScore01) {
        double score = anomalyScore01 == null ? 0.0 : anomalyScore01;
        String eventType = event.getEventType() == null ? "" : event.getEventType().toUpperCase();
        String outcome = event.getOutcome() == null ? "" : event.getOutcome().toUpperCase();
        Integer status = event.getStatusCode();

        if (eventType.contains("EXFIL") || eventType.contains("RANSOM")
                || (event.getRowsCount() != null && event.getRowsCount() >= 10_000)) {
            return 4; // CRITICAL
        }
        if (score >= 0.70 || eventType.contains("ADMIN") || eventType.contains("PRIVILEGE")
                || eventType.contains("SUSPICIOUS") || eventType.contains("LATERAL")
                || (event.getRowsCount() != null && event.getRowsCount() >= 1_000)) {
            return 3; // HIGH
        }
        if (score >= 0.40 || eventType.contains("FAIL") || eventType.contains("CREATEACCESSKEY")
                || "FAIL".equals(outcome) || "FAILED".equals(outcome)
                || "FAILURE".equals(outcome) || "DENIED".equals(outcome)
                || (status != null && status >= 400)) {
            return 2; // MEDIUM
        }
        return 1; // LOW
    }

    private static int severityRank(String severity) {
        if (severity == null) return 1;
        return switch (severity.toUpperCase()) {
            case "CRITICAL" -> 4;
            case "HIGH" -> 3;
            case "MEDIUM" -> 2;
            default -> 1;
        };
    }

    private static String severityLabel(int rank) {
        return switch (rank) {
            case 4 -> "CRITICAL";
            case 3 -> "HIGH";
            case 2 -> "MEDIUM";
            default -> "LOW";
        };
    }

    public record BatchIngestionResponse(
            String runId,
            int stored,
            int skipped,
            int alerts,
            int incidents
    ) {}
}
