package com.threattrace.backend.ml;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Calls the Python ML service: POST {url}/score with {items:[{entity, windowStart, features}]}.
 * Any problem (service off, timeout, bad answer) gives Optional.empty() and the caller uses the fallback.
 */
@Component
public class ScoringClient {

    private static final Logger log = LoggerFactory.getLogger(ScoringClient.class);

    private final boolean enabled;
    private final String url;
    private final Duration timeout;
    private final int chunkSize;
    private final HttpClient http;

    public ScoringClient(
            @Value("${threattrace.ml.enabled:true}") boolean enabled,
            @Value("${threattrace.ml.url:http://localhost:8000}") String url,
            @Value("${threattrace.ml.timeout-ms:2000}") int timeoutMs,
            @Value("${threattrace.ml.chunk-size:500}") int chunkSize) {
        this.enabled = enabled;
        this.url = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
        this.timeout = Duration.ofMillis(Math.max(200, timeoutMs));
        this.chunkSize = Math.max(1, chunkSize);
        this.http = HttpClient.newBuilder().connectTimeout(this.timeout).build();
    }

    public boolean isEnabled() {
        return enabled;
    }

    public Optional<List<ScoredWindow>> score(List<EntityWindow> windows) {

        if (!enabled || windows.isEmpty()) {
            return Optional.empty();
        }

        try {
            List<ScoredWindow> all = new ArrayList<>();

            for (int from = 0; from < windows.size(); from += chunkSize) {
                List<EntityWindow> chunk = windows.subList(from, Math.min(from + chunkSize, windows.size()));
                List<ScoredWindow> part = scoreChunk(chunk);
                if (part.size() != chunk.size()) {
                    log.warn("ML service returned {} results for {} windows; using the fallback scorer",
                            part.size(), chunk.size());
                    return Optional.empty();
                }
                all.addAll(part);
            }

            return Optional.of(all);

        } catch (Exception ex) {
            log.warn("ML service unavailable ({}); using the fallback scorer", ex.toString());
            return Optional.empty();
        }
    }

    private List<ScoredWindow> scoreChunk(List<EntityWindow> chunk) throws Exception {

        List<Object> items = new ArrayList<>();
        for (EntityWindow w : chunk) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("entity", w.entity());
            item.put("windowStart", w.windowStart().toString());
            item.put("features", w.features());
            items.add(item);
        }

        HttpRequest request = HttpRequest.newBuilder(URI.create(url + "/score"))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(MiniJson.write(Map.of("items", items))))
                .build();

        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            throw new IllegalStateException("HTTP " + response.statusCode());
        }

        Object parsed = MiniJson.parse(response.body());
        List<ScoredWindow> out = new ArrayList<>();

        if (!(parsed instanceof Map<?, ?> root)
                || !"ISOLATION_FOREST".equals(root.get("scoringMethod"))
                || !"ROBUST_BASELINE".equals(root.get("topFeaturesSource"))
                || !(root.get("results") instanceof List<?> results)) {
            throw new IllegalStateException("ML response has missing or unsupported scoring provenance");
        }

        for (Object r : results) {
            if (!(r instanceof Map<?, ?> row)) continue;

            List<ScoredWindow.Reason> top = new ArrayList<>();
            if (row.get("topFeatures") instanceof List<?> tf) {
                for (Object t : tf) {
                    if (t instanceof Map<?, ?> f) {
                        top.add(new ScoredWindow.Reason(
                                String.valueOf(f.get("name")),
                                number(f.get("observed")),
                                number(f.get("baseline"))));
                    }
                }
            }

            out.add(new ScoredWindow(
                    String.valueOf(row.get("entity")),
                    Instant.parse(String.valueOf(row.get("windowStart"))),
                    Math.max(0.0, Math.min(1.0, number(row.get("score")))),
                    top));
        }

        return out;
    }

    private static double number(Object o) {
        return o instanceof Number n ? n.doubleValue() : 0.0;
    }
}
