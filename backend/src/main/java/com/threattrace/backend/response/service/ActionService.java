package com.threattrace.backend.response.service;

import com.threattrace.backend.incident.dto.ActionItem;
import com.threattrace.backend.response.entity.IncidentAction;
import com.threattrace.backend.response.repository.IncidentActionRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.UUID;

@Service
public class ActionService {

    private final IncidentActionRepository actionRepository;

    public ActionService(IncidentActionRepository actionRepository) {
        this.actionRepository = actionRepository;
    }

    /** An analyst approves a recommended step. Approving twice is harmless. */
    @Transactional
    public ActionItem approve(UUID incidentId, UUID actionId) {

        IncidentAction action = actionRepository.findById(actionId)
                .filter(a -> incidentId.equals(a.getIncidentId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
                        "Action " + actionId + " not found for incident " + incidentId));

        if (!"APPROVED".equals(action.getStatus())) {
            action.setStatus("APPROVED");
            action.setApprovedAt(Instant.now());
            actionRepository.save(action);
        }

        return toItem(action);
    }

    public static ActionItem toItem(IncidentAction a) {
        return new ActionItem(a.getId().toString(), a.getText(), a.getSeverity(),
                a.getStatus(), a.getApprovedAt());
    }
}
