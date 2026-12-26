package com.threattrace.backend.ml;

import com.sun.net.httpserver.HttpServer;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static com.threattrace.backend.support.Fixtures.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnomalyServiceTest {

    private List<SecurityEvent> day() {
        List<SecurityEvent> events = new ArrayList<>();
        for (int u = 0; u < 20; u++) {                                    // a quiet working day
            events.add(successLogin("user" + u, "10.0.1." + u, 9 * 60 + u));
            events.add(dbQuery("user" + u, 100 + u * 10, 9 * 60 + u + 1));
        }
        for (int i = 0; i < 187; i++) events.add(failedLogin("jdoe", "203.0.113.45", i % 12));   // the attack
        events.add(dbQuery("jdoe", 18_400, 5));
        return events;
    }

    @Test
    void withoutTheMlServiceTheFallbackFindsTheAttacker() {
        AnomalyService service = new AnomalyService(new FeatureBuilder(),
                new ScoringClient(false, "http://127.0.0.1:1", 500, 500), new FallbackScorer());

        AnomalyResult result = service.analyze(day());

        assertEquals("FALLBACK", result.source());
        assertEquals(1.0, result.scoreByEntity().get("jdoe"));
        assertTrue(result.scoreByEntity().get("user3") < 0.6);
        assertTrue(result.reasonsFor(List.of("jdoe")).stream().anyMatch(r -> r.startsWith("dbRowsTotal = 18400")),
                result.reasonsFor(List.of("jdoe")).toString());
    }

    @Test
    void whenTheMlServiceAnswersItsScoresAreUsed() throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/score", exchange -> {
            // read the request to know how many items to answer for
            String in = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            StringBuilder out = new StringBuilder(
                    "{\"scoringMethod\":\"ISOLATION_FOREST\",\"topFeaturesSource\":\"ROBUST_BASELINE\",\"results\":[");
            int from = 0;
            boolean first = true;
            while (true) {
                int at = in.indexOf("\"entity\":\"", from);
                if (at < 0) break;
                int end = in.indexOf('"', at + 10);
                String entity = in.substring(at + 10, end);
                int ws = in.indexOf("\"windowStart\":\"", end) + 15;
                String windowStart = in.substring(ws, in.indexOf('"', ws));
                if (!first) out.append(',');
                first = false;
                out.append("{\"entity\":\"").append(entity).append("\",\"windowStart\":\"").append(windowStart)
                        .append("\",\"score\":").append(entity.equals("jdoe") ? "0.93" : "0.05")
                        .append(",\"topFeatures\":[{\"name\":\"failedLogins\",\"observed\":187,\"baseline\":0.4}]}");
                from = ws;
            }
            out.append("]}");
            byte[] body = out.toString().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        s.start();
        try {
            AnomalyService service = new AnomalyService(new FeatureBuilder(),
                    new ScoringClient(true, "http://127.0.0.1:" + s.getAddress().getPort(), 2000, 500), new FallbackScorer());

            AnomalyResult result = service.analyze(day());

            assertEquals("ISOLATION_FOREST", result.source());
            assertEquals(0.93, result.scoreByEntity().get("jdoe"));
            assertEquals(0.05, result.scoreByEntity().get("user3"));
            assertEquals("failedLogins = 187 (typical 0.40)", result.reasonsFor(List.of("jdoe")).get(0));
        } finally {
            s.stop(0);
        }
    }

    @Test
    void responseWithoutInferenceProvenanceUsesTheBaselineFallback() throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/score", exchange -> {
            byte[] body = "{\"results\":[]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        s.start();
        try {
            AnomalyService service = new AnomalyService(new FeatureBuilder(),
                    new ScoringClient(true, "http://127.0.0.1:" + s.getAddress().getPort(), 2000, 500),
                    new FallbackScorer());

            AnomalyResult result = service.analyze(day());

            assertEquals("FALLBACK", result.source());
            assertEquals(1.0, result.scoreByEntity().get("jdoe"));
        } finally {
            s.stop(0);
        }
    }

    @Test
    void noEventsMeansNothingToScore() {
        AnomalyService service = new AnomalyService(new FeatureBuilder(),
                new ScoringClient(false, "http://127.0.0.1:1", 500, 500), new FallbackScorer());

        AnomalyResult result = service.analyze(List.of());

        assertEquals("NONE", result.source());
        assertNull(result.bestScore(List.of("jdoe")));
        assertNotNull(result.reasonsFor(List.of("jdoe")));
    }
}
