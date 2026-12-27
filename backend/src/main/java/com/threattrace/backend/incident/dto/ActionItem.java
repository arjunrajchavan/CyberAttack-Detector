package com.threattrace.backend.incident.dto;

import java.time.Instant;

public record ActionItem(String id, String text, String severity, String status, Instant approvedAt) {}
