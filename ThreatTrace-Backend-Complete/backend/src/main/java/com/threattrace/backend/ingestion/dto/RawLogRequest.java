package com.threattrace.backend.ingestion.dto;

import jakarta.validation.constraints.NotBlank;

public record RawLogRequest(
        @NotBlank String rawLog
) {}
