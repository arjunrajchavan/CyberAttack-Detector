package com.threattrace.backend.ingestion.service;

import com.threattrace.backend.ingestion.dto.EventPage;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.ingestion.repository.SecurityEventRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Locale;

@Service
public class EventSearchService {

    public static final int MAX_PAGE_SIZE = 200;

    private final SecurityEventRepository repository;

    public EventSearchService(SecurityEventRepository repository) {
        this.repository = repository;
    }

    /**
     * Filters: runId, sourceType (AUTH, WEB, DATABASE, ENDPOINT, CLOUD) and a free-text q that is
     * matched against user, IP, host, process, resource, event type and the raw line.
     * Oldest event first. size is capped at 200.
     */
    public EventPage search(String runId, String q, String sourceType, int page, int size) {

        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);

        String run = blankToNull(runId);
        String type = blankToNull(sourceType);
        type = type == null ? null : type.toUpperCase(Locale.ROOT);
        String text = blankToNull(q);

        Sort sort = Sort.by(Sort.Direction.ASC, "timestamp");

        // No free text: let the database do the paging.
        if (text == null) {
            Pageable pageable = PageRequest.of(safePage, safeSize, sort);
            Page<SecurityEvent> result;
            if (run != null && type != null) {
                result = repository.findByRunIdAndSourceType(run, type, pageable);
            } else if (run != null) {
                result = repository.findByRunId(run, pageable);
            } else if (type != null) {
                result = repository.findBySourceType(type, pageable);
            } else {
                result = repository.findAll(pageable);
            }
            return new EventPage(result.getContent(), result.getTotalElements(),
                    result.getTotalPages(), safePage, safeSize);
        }

        // Free text: narrow by run/type in the database, then filter and page in memory.
        List<SecurityEvent> candidates;
        if (run != null && type != null) {
            candidates = repository.findByRunIdAndSourceType(run, type, sort);
        } else if (run != null) {
            candidates = repository.findByRunId(run, sort);
        } else if (type != null) {
            candidates = repository.findBySourceType(type, sort);
        } else {
            candidates = repository.findAll(sort);
        }

        String needle = text.toLowerCase(Locale.ROOT);
        List<SecurityEvent> matches = candidates.stream()
                .filter(e -> matches(e, needle))
                .toList();

        int from = Math.min(safePage * safeSize, matches.size());
        int to = Math.min(from + safeSize, matches.size());
        int totalPages = (int) Math.ceil(matches.size() / (double) safeSize);

        return new EventPage(matches.subList(from, to), matches.size(), totalPages, safePage, safeSize);
    }

    static boolean matches(SecurityEvent e, String needle) {
        return contains(e.getUser(), needle)
                || contains(e.getSrcIp(), needle)
                || contains(e.getHost(), needle)
                || contains(e.getProcess(), needle)
                || contains(e.getResource(), needle)
                || contains(e.getEventType(), needle)
                || contains(e.getRaw(), needle);
    }

    private static boolean contains(String value, String needle) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(needle);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
