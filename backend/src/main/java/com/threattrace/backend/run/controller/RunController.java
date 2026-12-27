package com.threattrace.backend.run.controller;

import com.threattrace.backend.run.dto.RunSummary;
import com.threattrace.backend.run.dto.RiskSampleResponse;
import com.threattrace.backend.run.service.RunService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/runs")
public class RunController {

    private final RunService runService;

    public RunController(RunService runService) {
        this.runService = runService;
    }

    // GET /api/v1/runs  -> newest run first
    @GetMapping
    public List<RunSummary> list() {
        return runService.list();
    }

    @GetMapping("/{runId}/risk-samples")
    public List<RiskSampleResponse> riskSamples(@PathVariable String runId) {
        return runService.riskSamples(runId);
    }
}
