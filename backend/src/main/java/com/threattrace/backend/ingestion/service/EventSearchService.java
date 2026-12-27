package com.threattrace.backend.ingestion.service;

import com.threattrace.backend.ingestion.dto.EventPage;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;

@Service
public class EventSearchService {

    public static final int MAX_PAGE_SIZE = 200;

    private final SecurityEventRepository repository;

    public EventSearchService(SecurityEventRepository repository) {
        this.repository = repository;
    }

    public EventPage search(String runId, String q, String sourceType, int page, int size) {
        return search(runId, q, sourceType, null, null, "oldest", page, size);
    }

    /**
     * Filters and pagination are applied by the database across the full result set.
     * Severity, stage, and incident filters are not available because SecurityEvent has no such fields.
     */
    public EventPage search(String runId, String q, String sourceType, LocalDate from, LocalDate to,
                            String sortOrder, int page, int size) {

        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);

        String run = blankToNull(runId);
        String type = blankToNull(sourceType);
        type = type == null ? null : type.toUpperCase(Locale.ROOT);
        String text = blankToNull(q);
        String order = sortOrder == null || sortOrder.isBlank()
                ? "oldest" : sortOrder.trim().toLowerCase(Locale.ROOT);
        if (!"oldest".equals(order) && !"newest".equals(order)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "sortOrder must be either oldest or newest");
        }
        if (from != null && to != null && from.isAfter(to)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "from date must not be after to date");
        }

        Instant fromTime = from == null ? null : from.atStartOfDay().toInstant(ZoneOffset.UTC);
        Instant toExclusive = to == null ? null : to.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC);
        Sort.Direction direction = "newest".equals(order) ? Sort.Direction.DESC : Sort.Direction.ASC;
        Sort sort = Sort.by(direction, "timestamp").and(Sort.by(Sort.Direction.ASC, "id"));
        Pageable pageable = PageRequest.of(safePage, safeSize, sort);
        Page<SecurityEvent> result = repository.search(
                run,
                type,
                fromTime,
                toExclusive,
                text == null ? null : text.toLowerCase(Locale.ROOT),
                pageable
        );
        List<SecurityEvent> events = result.getContent();
        for (SecurityEvent event : events) {
            double score01 = event.getAnomalyScore() == null ? 0.0 : event.getAnomalyScore() / 100.0;
            int derivedRank = com.threattrace.backend.ingestion.controller.IngestionController
                    .deriveEventSeverityRank(event, score01);
            int currentRank = switch (event.getSeverity() == null ? "" : event.getSeverity().toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> 4;
                case "HIGH" -> 3;
                case "MEDIUM" -> 2;
                case "LOW" -> 1;
                default -> 0;
            };
            if (currentRank == 0 || derivedRank > currentRank) {
                event.setSeverity(switch (derivedRank) {
                    case 4 -> "CRITICAL";
                    case 3 -> "HIGH";
                    case 2 -> "MEDIUM";
                    default -> "LOW";
                });
            }
            if (event.getAnomalyScore() == null || (derivedRank > currentRank && event.getAnomalyScore() <= 15.0)) {
                event.setAnomalyScore(switch (event.getSeverity()) {
                    case "CRITICAL" -> 90.0;
                    case "HIGH" -> 70.0;
                    case "MEDIUM" -> 45.0;
                    default -> 15.0;
                });
            }
        }
        return new EventPage(
                events,
                result.getTotalElements(),
                result.getTotalPages(),
                safePage,
                safeSize,
                new EventPage.EventFilters(repository.findDistinctSourceTypes(run))
        );
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
