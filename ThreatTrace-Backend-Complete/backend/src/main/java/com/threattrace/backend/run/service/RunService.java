package com.threattrace.backend.run.service;

import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.detection.repository.AlertRepository;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import com.threattrace.backend.run.dto.RunSummary;
import com.threattrace.backend.run.dto.RiskSampleResponse;
import com.threattrace.backend.run.entity.IngestRun;
import com.threattrace.backend.run.entity.RunRiskSample;
import com.threattrace.backend.run.repository.IngestRunRepository;
import com.threattrace.backend.run.repository.RunRiskSampleRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class RunService {

    private final IngestRunRepository runRepository;
    private final SecurityEventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final IncidentRepository incidentRepository;
    private final RunRiskSampleRepository riskSampleRepository;

    public RunService(IngestRunRepository runRepository,
                      SecurityEventRepository eventRepository,
                      AlertRepository alertRepository,
                      IncidentRepository incidentRepository,
                      RunRiskSampleRepository riskSampleRepository) {
        this.runRepository = runRepository;
        this.eventRepository = eventRepository;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.riskSampleRepository = riskSampleRepository;
    }

    /** Called once at the end of every batch ingest. Posting the same runId again updates the row. */
    @Transactional
    public IngestRun record(String runId, List<SecurityEvent> events, int skipped) {

        IngestRun run = runRepository.findById(runId).orElseGet(IngestRun::new);

        run.setRunId(runId);
        run.setEventCount(eventRepository.countByRunId(runId));
        run.setAlertCount((int) alertRepository.countByRunId(runId));
        run.setIncidentCount((int) incidentRepository.countByRunId(runId));
        run.setSkipped(skipped);

        Instant first = null;
        Instant last = null;
        for (SecurityEvent e : events) {
            Instant t = e.getTimestamp();
            if (t == null) {
                continue;
            }
            if (first == null || t.isBefore(first)) first = t;
            if (last == null || t.isAfter(last)) last = t;
        }
        run.setFirstEventTime(first);
        run.setLastEventTime(last);

        if (run.getCreatedAt() == null) {
            run.setCreatedAt(Instant.now());
        }

        IngestRun savedRun = runRepository.save(run);
        var incidents = incidentRepository.findByRunIdOrderByRiskScoreDesc(runId);
        var highestRiskIncident = incidents.stream().findFirst().orElse(null);
        riskSampleRepository.save(new RunRiskSample(
                runId,
                Instant.now(),
                highestRiskIncident == null ? null : highestRiskIncident.getRiskScore(),
                highestRiskIncident == null || highestRiskIncident.getAnomalySource() == null
                        ? "NONE" : highestRiskIncident.getAnomalySource(),
                incidents.size()
        ));
        return savedRun;
    }

    @Transactional(readOnly = true)
    public List<RiskSampleResponse> riskSamples(String runId) {
        if (!runRepository.existsById(runId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Run not found: " + runId);
        }
        return riskSampleRepository.findByRunIdOrderByObservedAtAscIdAsc(runId).stream()
                .map(sample -> new RiskSampleResponse(
                        sample.getRunId(),
                        sample.getObservedAt(),
                        sample.getRiskScore(),
                        sample.getAnomalySource(),
                        sample.getIncidentCount()
                ))
                .toList();
    }

    /** Newest run first. */
    public List<RunSummary> list() {
        return runRepository.findAllByOrderByCreatedAtDesc().stream()
                .map(RunService::toSummary)
                .toList();
    }

    public Optional<IngestRun> latest() {
        return runRepository.findFirstByOrderByCreatedAtDesc();
    }

    static RunSummary toSummary(IngestRun r) {
        return new RunSummary(r.getRunId(), r.getEventCount(), r.getEventCount(), r.getSkipped(),
                r.getAlertCount(), r.getIncidentCount(),
                r.getFirstEventTime(), r.getLastEventTime(), r.getCreatedAt());
    }
}
