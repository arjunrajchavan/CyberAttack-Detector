package com.threattrace.backend.incident.dto;

import java.time.Instant;
import java.util.List;

public record GraphResponse(List<Node> nodes, List<Edge> edges) {

    public record Node(String id, String type, String label, int risk,
                       List<String> relatedStageIds, List<String> relatedAlertIds) {}

    public record Edge(String id, String source, String target, String label,
                       String stage, Instant timestamp, boolean attackPath,
                       String stageId, String relatedAlertId) {}
}
