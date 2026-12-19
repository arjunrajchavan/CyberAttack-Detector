package com.threattrace.backend.ingestion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.util.List;

public record RawLogBatchRequest(

        @NotBlank(message = "runId is required")
        @Size(max = 100, message = "runId is too long")
        String runId,

        @NotEmpty(message = "rawLogs must contain at least one line")
        List<String> rawLogs
) {}
