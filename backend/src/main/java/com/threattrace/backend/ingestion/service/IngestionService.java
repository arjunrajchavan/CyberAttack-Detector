
package com.threattrace.backend.ingestion.service;

import com.threattrace.backend.ingestion.dto.IngestEventRequest;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class IngestionService {

    private final SecurityEventRepository securityEventRepository;

    public IngestionService(SecurityEventRepository securityEventRepository) {
        this.securityEventRepository = securityEventRepository;
    }

    public SecurityEvent ingestEvent(IngestEventRequest request) {

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(request.timestamp());
        event.setSourceType(request.sourceType());
        event.setHost(request.host());
        event.setUser(request.user());
        event.setSrcIp(request.srcIp());
        event.setDstIp(request.dstIp());
        event.setEventType(request.eventType());
        event.setOutcome(request.outcome());
        event.setProcess(request.process());
        event.setResource(request.resource());

        event.setHttpMethod(request.httpMethod());
        event.setStatusCode(request.statusCode());
        event.setRowsCount(request.rowsCount());

        event.setRaw(request.raw());
        event.setMitreTag(request.mitreTag());
        event.setAnomalyScore(request.anomalyScore());

        return securityEventRepository.save(event);
    }

    public List<SecurityEvent> getAllEvents() {
        return securityEventRepository.findAll();
    }

    public SecurityEvent saveNormalizedEvent(SecurityEvent event) {
        return securityEventRepository.save(event);
    }


    public List<SecurityEvent> saveAllNormalizedEvents(
            List<SecurityEvent> events
    ) {
        return securityEventRepository.saveAll(events);
    }

    /** Replace all events for one run so replaying the same runId is idempotent. */
    @Transactional
    public List<SecurityEvent> replaceForRun(
            String runId,
            List<SecurityEvent> events
    ) {
        securityEventRepository.deleteByRunId(runId);
        return securityEventRepository.saveAll(events);
    }

}
