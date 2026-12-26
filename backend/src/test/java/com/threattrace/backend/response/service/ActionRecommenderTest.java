package com.threattrace.backend.response.service;

import com.threattrace.backend.detection.entity.Alert;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.threattrace.backend.support.Fixtures.alert;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ActionRecommenderTest {

    private final ActionRecommender recommender = new ActionRecommender();

    @Test
    void mostUrgentStepsComeFirstAndDuplicatesAreListedOnce() {
        List<Alert> alerts = List.of(
                alert("WEB_SCAN", "RECONNAISSANCE", "MEDIUM", null, "203.0.113.45", null, 0),
                alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "jdoe", "203.0.113.45", "vpn-gw", 5),
                alert("LOGIN_AFTER_BRUTE_FORCE", "INITIAL_ACCESS", "CRITICAL", "jdoe", "203.0.113.45", "vpn-gw", 20));

        List<ActionRecommender.Recommendation> steps = recommender.recommend(alerts);

        assertEquals("Disable jdoe and revoke active sessions", steps.get(0).text());
        assertEquals("CRITICAL", steps.get(0).severity());

        long blocks = steps.stream().filter(s -> s.text().equals("Block 203.0.113.45 at the firewall")).count();
        assertEquals(1, blocks);

        // severities never go back up
        int previous = 0;
        for (ActionRecommender.Recommendation s : steps) {
            int rank = switch (s.severity()) { case "CRITICAL" -> 0; case "HIGH" -> 1; default -> 2; };
            assertTrue(rank >= previous, steps.toString());
            previous = rank;
        }
    }

    @Test
    void lateralMovementNamesEveryHost() {
        Alert lateral = alert("LATERAL_MOVEMENT", "LATERAL_MOVEMENT", "HIGH", "jdoe", null, "fs-03", 0);
        lateral.setHosts("db-01,app-02,fs-03");

        List<ActionRecommender.Recommendation> steps = recommender.recommend(List.of(lateral));

        assertEquals("Isolate db-01, app-02, fs-03 for forensics", steps.get(0).text());
    }

    @Test
    void exfiltrationAndBulkReadAreCritical() {
        List<Alert> alerts = new ArrayList<>();
        alerts.add(alert("BULK_DB_READ", "COLLECTION", "CRITICAL", "jdoe", null, null, 0));
        alerts.add(alert("DATA_EXFILTRATION", "EXFILTRATION", "CRITICAL", "jdoe", null, "db-01", 4));

        List<ActionRecommender.Recommendation> steps = recommender.recommend(alerts);

        assertEquals(2, steps.size());
        assertTrue(steps.stream().allMatch(s -> s.severity().equals("CRITICAL")));
        assertTrue(steps.stream().anyMatch(s -> s.text().contains("Block outbound transfers from db-01")));
    }

    @Test
    void noAlertsMeansNoSteps() {
        assertEquals(0, recommender.recommend(List.of()).size());
    }
}
