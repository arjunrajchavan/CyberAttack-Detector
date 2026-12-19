
package com.threattrace.backend.ingestion.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record IngestEventRequest(

        @NotNull
        Instant timestamp,

        @NotBlank
        String sourceType,

        String host,

        String user,

        String srcIp,

        String dstIp,

        @NotBlank
        String eventType,

        String outcome,

        String process,

        String resource,

        String httpMethod,

        Integer statusCode,

        Integer rowsCount,

        @Size(max = 5000)
        String raw,

        String mitreTag,

        Double anomalyScore

) {
}
