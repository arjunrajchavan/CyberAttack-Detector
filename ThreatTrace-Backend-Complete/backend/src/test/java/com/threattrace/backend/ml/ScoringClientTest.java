package com.threattrace.backend.ml;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScoringClientTest {

    private static EntityWindow window(String entity, double dbRows) {
        Map<String, Double> f = new LinkedHashMap<>();
        for (String name : FeatureBuilder.FEATURES) f.put(name, 0.0);
        f.put("dbRowsTotal", dbRows);
        return new EntityWindow(entity, Instant.parse("2026-12-09T03:00:00Z"), f);
    }

    /** Starts a fake ML service on a free port. The handler decides status and body. */
    private static HttpServer server(int status, String body, AtomicReference<String> received) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/score", exchange -> {
            if (received != null) {
                received.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            }
            byte[] out = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        s.start();
        return s;
    }

    private static ScoringClient client(HttpServer s) {
        return new ScoringClient(true, "http://127.0.0.1:" + s.getAddress().getPort(), 2000, 500);
    }

    @Test
    void parsesScoresAndReasonsFromTheService() throws Exception {
        AtomicReference<String> received = new AtomicReference<>();
        HttpServer s = server(200,
                "{\"scoringMethod\":\"ISOLATION_FOREST\",\"topFeaturesSource\":\"ROBUST_BASELINE\","
                        + "\"results\":[{\"entity\":\"jdoe\",\"windowStart\":\"2026-12-09T03:00:00Z\",\"score\":0.97,"
                        + "\"topFeatures\":[{\"name\":\"dbRowsTotal\",\"observed\":18400,\"baseline\":21.4}]}]}",
                received);
        try {
            Optional<List<ScoredWindow>> result = client(s).score(List.of(window("jdoe", 18_400)));

            assertTrue(result.isPresent());
            ScoredWindow w = result.get().get(0);
            assertEquals("jdoe", w.entity());
            assertEquals(0.97, w.score());
            assertEquals("dbRowsTotal", w.top().get(0).name());
            assertEquals(18_400.0, w.top().get(0).observed());

            // what we sent
            assertTrue(received.get().contains("\"entity\":\"jdoe\""), received.get());
            assertTrue(received.get().contains("\"windowStart\":\"2026-12-09T03:00:00Z\""), received.get());
            assertTrue(received.get().contains("\"dbRowsTotal\":18400"), received.get());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void anErrorStatusGivesNoResult() throws Exception {
        HttpServer s = server(503, "{\"detail\":\"model not loaded\"}", null);
        try {
            assertFalse(client(s).score(List.of(window("jdoe", 1))).isPresent());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void aWrongNumberOfResultsGivesNoResult() throws Exception {
        HttpServer s = server(200,
                "{\"scoringMethod\":\"ISOLATION_FOREST\",\"topFeaturesSource\":\"ROBUST_BASELINE\",\"results\":[]}",
                null);
        try {
            assertFalse(client(s).score(List.of(window("jdoe", 1))).isPresent());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void garbageGivesNoResult() throws Exception {
        HttpServer s = server(200, "<html>not json</html>", null);
        try {
            assertFalse(client(s).score(List.of(window("jdoe", 1))).isPresent());
        } finally {
            s.stop(0);
        }
    }

    @Test
    void aServiceThatIsNotRunningGivesNoResult() throws Exception {
        HttpServer s = server(200, "{}", null);
        int port = s.getAddress().getPort();
        s.stop(0);   // nothing listens on this port any more

        ScoringClient c = new ScoringClient(true, "http://127.0.0.1:" + port, 1000, 500);
        assertFalse(c.score(List.of(window("jdoe", 1))).isPresent());
    }

    @Test
    void aDisabledClientDoesNotCallTheService() {
        ScoringClient c = new ScoringClient(false, "http://127.0.0.1:1", 1000, 500);
        assertFalse(c.isEnabled());
        assertFalse(c.score(List.of(window("jdoe", 1))).isPresent());
    }
}
