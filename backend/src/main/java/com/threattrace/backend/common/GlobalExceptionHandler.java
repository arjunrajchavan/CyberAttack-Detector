package com.threattrace.backend.common;

import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

/**
 * Known errors leave the API as JSON {"status": 400, "message": "..."}; the dashboard shows "message".
 * Everything else (unknown URL, bad UUID, unexpected failure) keeps Spring's own status code and JSON error
 * body, which also carries "message" because of server.error.include-message in application.properties.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    // Raised by the services: 404 unknown id, 400 bad status, ...
    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, Object>> handleStatus(ResponseStatusException ex) {
        String message = ex.getReason() != null ? ex.getReason() : "Request failed";
        return ResponseEntity.status(ex.getStatusCode())
                .body(body(ex.getStatusCode().value(), message));
    }

    // @Valid failed: runId missing, rawLogs empty, ...
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        String message = ex.getBindingResult().getFieldErrors().stream()
                .findFirst()
                .map(f -> f.getField() + ": " + f.getDefaultMessage())
                .orElse("Invalid request");
        return ResponseEntity.badRequest().body(body(400, message));
    }

    // Body is not valid JSON or has the wrong types
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadable(HttpMessageNotReadableException ex) {
        return ResponseEntity.badRequest().body(body(400, "Malformed JSON request body"));
    }

    private static Map<String, Object> body(int status, String message) {
        return Map.of("status", status, "message", message);
    }
}
