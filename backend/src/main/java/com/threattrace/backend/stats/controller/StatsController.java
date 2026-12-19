package com.threattrace.backend.stats.controller;

import com.threattrace.backend.stats.dto.StatsResponse;
import com.threattrace.backend.stats.service.StatsService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/stats")
public class StatsController {

    private final StatsService statsService;

    public StatsController(StatsService statsService) {
        this.statsService = statsService;
    }

    // GET /api/v1/stats?runId=...   (runId optional: latest run)
    @GetMapping
    public StatsResponse stats(@RequestParam(required = false) String runId) {
        return statsService.stats(runId);
    }
}
