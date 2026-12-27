package com.threattrace.backend.ml;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Anomaly scores for one run: asks the Python ML service, and if that is not available
 * uses the built-in fallback scorer. Never throws, so ingestion cannot fail because of ML.
 */
@Service
public class AnomalyService {

    private static final Logger log = LoggerFactory.getLogger(AnomalyService.class);

    private final FeatureBuilder featureBuilder;
    private final ScoringClient scoringClient;
    private final FallbackScorer fallbackScorer;

    public AnomalyService(FeatureBuilder featureBuilder,
                          ScoringClient scoringClient,
                          FallbackScorer fallbackScorer) {
        this.featureBuilder = featureBuilder;
        this.scoringClient = scoringClient;
        this.fallbackScorer = fallbackScorer;
    }

    public AnomalyResult analyze(List<SecurityEvent> events) {

        try {
            List<EntityWindow> windows = featureBuilder.build(events);

            if (windows.isEmpty()) {
                return AnomalyResult.none();
            }

            Optional<List<ScoredWindow>> fromMl = scoringClient.score(windows);

            String source = fromMl.isPresent() ? "ISOLATION_FOREST" : "FALLBACK";
            List<ScoredWindow> scored = fromMl.orElseGet(() -> fallbackScorer.score(windows));

            log.info("Anomaly scoring: {} windows scored by {}", scored.size(), source);

            return toResult(source, scored);

        } catch (Exception ex) {
            log.error("Anomaly scoring failed, continuing without it", ex);
            return AnomalyResult.none();
        }
    }

    static AnomalyResult toResult(String source, List<ScoredWindow> scored) {

        Map<String, Double> best = new HashMap<>();
        Map<String, List<String>> reasons = new HashMap<>();

        for (ScoredWindow w : scored) {
            Double old = best.get(w.entity());
            if (old == null || w.score() > old) {
                best.put(w.entity(), w.score());
                List<String> text = new ArrayList<>();
                for (ScoredWindow.Reason r : w.top()) {
                    text.add(r.name() + " = " + format(r.observed()) + " (typical " + format(r.baseline()) + ")");
                }
                reasons.put(w.entity(), text);
            }
        }

        return new AnomalyResult(source, best, reasons);
    }

    private static String format(double v) {
        return v == Math.rint(v) ? String.valueOf((long) v) : String.format(Locale.ROOT, "%.2f", v);
    }
}
