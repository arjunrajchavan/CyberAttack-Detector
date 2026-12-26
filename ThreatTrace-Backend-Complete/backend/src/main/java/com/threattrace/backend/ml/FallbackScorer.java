package com.threattrace.backend.ml;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Built-in scorer used when the Python ML service is off or too slow.
 * For every feature: the typical value is the median over the windows where that feature is non-zero
 * (web IPs have no logins, users have no 404s, so zeros would drag every median to 0), the spread is
 * 1.4826 x MAD with a floor (so a feature that never moves cannot give an infinite score).
 * The fallback score is min(1, largest z-score / 8); its 0.6 alert threshold is fallback-specific.
 */
@Component
public class FallbackScorer {

    private static final double Z_SCALE = 8.0;

    // Smallest spread we trust for each feature
    private static final Map<String, Double> FLOOR = Map.of(
            "failedLogins", 1.0,
            "successLogins", 1.0,
            "failedRatio", 0.25,
            "distinctHosts", 1.0,
            "distinctSrcIps", 1.0,
            "dbRowsTotal", 50.0,
            "web404Count", 1.0,
            "offHours", 1.0);

    public List<ScoredWindow> score(List<EntityWindow> windows) {

        if (windows.isEmpty()) {
            return List.of();
        }

        Map<String, double[]> typical = new java.util.LinkedHashMap<>();   // feature -> {median, sigma}
        for (String feature : FeatureBuilder.FEATURES) {
            double[] values = windows.stream()
                    .mapToDouble(w -> w.features().getOrDefault(feature, 0.0))
                    .filter(v -> v != 0.0)          // only windows where the feature happens at all
                    .toArray();
            double median = median(values);
            double[] dev = Arrays.stream(values).map(v -> Math.abs(v - median)).toArray();
            double sigma = Math.max(1.4826 * median(dev), FLOOR.getOrDefault(feature, 1.0));
            typical.put(feature, new double[]{median, sigma});
        }

        List<ScoredWindow> out = new ArrayList<>();

        for (EntityWindow w : windows) {

            List<ScoredWindow.Reason> reasons = new ArrayList<>();
            List<Double> zs = new ArrayList<>();

            for (String feature : FeatureBuilder.FEATURES) {
                double observed = w.features().getOrDefault(feature, 0.0);
                double[] t = typical.get(feature);
                double z = Math.max(0.0, (observed - t[0]) / t[1]);   // only "more than usual" counts
                zs.add(z);
                reasons.add(new ScoredWindow.Reason(feature, observed, t[0]));
            }

            double maxZ = zs.stream().mapToDouble(Double::doubleValue).max().orElse(0.0);

            // Top 3 features by z-score
            List<Integer> order = new ArrayList<>();
            for (int i = 0; i < zs.size(); i++) order.add(i);
            order.sort(Comparator.comparing((Integer i) -> zs.get(i)).reversed());
            List<ScoredWindow.Reason> top = new ArrayList<>();
            for (int k = 0; k < Math.min(3, order.size()); k++) {
                if (zs.get(order.get(k)) > 0) top.add(reasons.get(order.get(k)));
            }

            out.add(new ScoredWindow(w.entity(), w.windowStart(), Math.min(1.0, maxZ / Z_SCALE), top));
        }

        return out;
    }

    static double median(double[] values) {
        if (values.length == 0) return 0.0;
        double[] sorted = values.clone();
        Arrays.sort(sorted);
        int n = sorted.length;
        return n % 2 == 1 ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;
    }
}
