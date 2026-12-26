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
                ingestionService.replaceForRun(runId, normalized.events());

        List<Alert> alerts = ruleEngine.replaceForRun(runId, savedEvents);

        AnomalyResult anomaly = anomalyService.analyze(savedEvents);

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

    public record BatchIngestionResponse(
            String runId,
            int stored,
            int skipped,
            int alerts,
            int incidents
    ) {}
}
