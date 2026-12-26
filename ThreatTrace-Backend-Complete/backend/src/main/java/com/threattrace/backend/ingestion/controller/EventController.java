package com.threattrace.backend.ingestion.controller;

import com.threattrace.backend.ingestion.dto.EventPage;
import com.threattrace.backend.ingestion.service.EventSearchService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.format.annotation.DateTimeFormat;

import java.time.LocalDate;

@RestController
@RequestMapping("/api/v1/events")
public class EventController {

    private final EventSearchService searchService;

    public EventController(EventSearchService searchService) {
        this.searchService = searchService;
    }

    // GET /api/v1/events?runId=&q=&sourceType=&from=&to=&sortOrder=&page=0&size=50
    @GetMapping
    public EventPage search(
            @RequestParam(required = false) String runId,
            @RequestParam(required = false) String q,
            @RequestParam(required = false) String sourceType,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate to,
            @RequestParam(defaultValue = "oldest") String sortOrder,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        return searchService.search(runId, q, sourceType, from, to, sortOrder, page, size);
    }
}
