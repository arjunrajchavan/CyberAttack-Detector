package com.threattrace.backend.incident.dto;

import jakarta.validation.constraints.Size;

// Both fields optional: send only what changes.
public record IncidentUpdateRequest(
        String status,
        @Size(max = 2000) String analystNotes
) {}
