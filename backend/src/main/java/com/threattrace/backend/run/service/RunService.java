package com.threattrace.backend.run.service;

import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.detection.repository.AlertRepository;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import com.threattrace.backend.run.dto.RunSummary;
import com.threattrace.backend.run.entity.IngestRun;
import com.threattrace.backend.run.repository.IngestRunRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class RunService {

    private final IngestRunRepository runRepository;
    private final SecurityEventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final IncidentRepository incidentRepository;

    public RunService(IngestRunRepository runRepository,
                      SecurityEventRepository eventRepository,
                      AlertRepository alertRepository,
                      IncidentRepository incidentRepository) {
        this.runRepository = runRepository;
        this.eventRepository = eventRepository;
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
    }

    /** Called once at the end of every batch ingest. Posting the same runId again updates the row. */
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

        return runRepository.save(run);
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
        return new RunSummary(r.getRunId(), r.getEventCount(), r.getSkipped(),
                r.getAlertCount(), r.getIncidentCount(),
                r.getFirstEventTime(), r.getLastEventTime(), r.getCreatedAt());
    }
}
