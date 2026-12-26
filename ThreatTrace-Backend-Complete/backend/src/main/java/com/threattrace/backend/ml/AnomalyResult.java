package com.threattrace.backend.ml;

import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Highest anomaly score per entity for one run, with the reasons behind it.
 * source: "ISOLATION_FOREST", "FALLBACK" (built-in robust-baseline scorer), or "NONE".
 */
public record AnomalyResult(String source,
                            Map<String, Double> scoreByEntity,
                            Map<String, List<String>> reasonsByEntity) {

    public static AnomalyResult none() {
        return new AnomalyResult("NONE", Map.of(), Map.of());
    }

    /** Highest score among the given entities, or null when none of them was scored. */
    public Double bestScore(Collection<String> entities) {
        Double best = null;
        for (String e : entities) {
            Double s = scoreByEntity.get(e);
            if (s != null && (best == null || s > best)) {
                best = s;
            }
        }
        return best;
    }

    /** Reasons of the highest scoring entity among the given ones. */
    public List<String> reasonsFor(Collection<String> entities) {
        String bestEntity = null;
        double best = -1;
        for (String e : entities) {
            Double s = scoreByEntity.get(e);
            if (s != null && s > best) {
                best = s;
                bestEntity = e;
            }
        }
        return bestEntity == null ? List.of() : reasonsByEntity.getOrDefault(bestEntity, List.of());
    }
}
