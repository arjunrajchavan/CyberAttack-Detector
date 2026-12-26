package com.threattrace.backend.response.controller;

import com.threattrace.backend.incident.dto.ActionItem;
import com.threattrace.backend.response.service.ActionService;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/incidents/{incidentId}/actions")
public class ActionController {

    private final ActionService actionService;

    public ActionController(ActionService actionService) {
        this.actionService = actionService;
    }

    // POST /api/v1/incidents/{incidentId}/actions/{actionId}/approve
    @PostMapping("/{actionId}/approve")
    public ActionItem approve(@PathVariable UUID incidentId, @PathVariable UUID actionId) {
        return actionService.approve(incidentId, actionId);
    }
}
