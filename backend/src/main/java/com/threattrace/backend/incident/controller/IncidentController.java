package com.threattrace.backend.incident.controller;

import com.threattrace.backend.incident.dto.GraphResponse;
import com.threattrace.backend.incident.dto.IncidentDetail;
import com.threattrace.backend.incident.dto.IncidentSummary;
import com.threattrace.backend.incident.dto.IncidentUpdateRequest;
import com.threattrace.backend.incident.service.IncidentService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/incidents")
public class IncidentController {

    private final IncidentService incidentService;

    public IncidentController(IncidentService incidentService) {
        this.incidentService = incidentService;
    }

    // GET /api/v1/incidents?runId=demo-1215-102259   (runId optional: all runs)
    @GetMapping
    public List<IncidentSummary> list(@RequestParam(required = false) String runId) {
        return incidentService.list(runId);
    }

    @GetMapping("/{id}")
    public IncidentDetail detail(@PathVariable UUID id) {
        return incidentService.detail(id);
    }

    @GetMapping("/{id}/graph")
    public GraphResponse graph(@PathVariable UUID id) {
        return incidentService.graph(id);
    }

    // PATCH body: { "status": "INVESTIGATING", "analystNotes": "..." }  (either field optional)
    @PatchMapping("/{id}")
    public IncidentDetail update(@PathVariable UUID id,
                                 @Valid @RequestBody IncidentUpdateRequest request) {
        return incidentService.update(id, request);
    }
}
