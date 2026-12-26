package com.threattrace.backend.ml;

import java.time.Instant;
import java.util.List;

/** The score of one window (0 to 1, higher = more unusual) and the features that explain it. */
public record ScoredWindow(String entity, Instant windowStart, double score, List<Reason> top) {

    public record Reason(String name, double observed, double baseline) {}
}
