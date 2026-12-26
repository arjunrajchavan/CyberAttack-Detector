package com.threattrace.backend.ingestion.dto;

import com.threattrace.backend.ingestion.entity.SecurityEvent;

import java.util.List;

public record EventPage(
        List<SecurityEvent> content,
        long totalElements,
        int totalPages,
        int page,
        int size,
        EventFilters availableFilters
) {
    public record EventFilters(List<String> sources) {}
}
