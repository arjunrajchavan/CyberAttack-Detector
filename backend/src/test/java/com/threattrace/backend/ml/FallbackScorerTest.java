package com.threattrace.backend.ml;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FallbackScorerTest {

    private final FallbackScorer scorer = new FallbackScorer();

    private EntityWindow window(String entity, int hour, double failed, double rows) {
        Map<String, Double> f = new LinkedHashMap<>();
        for (String name : FeatureBuilder.FEATURES) f.put(name, 0.0);
        f.put("failedLogins", failed);
        f.put("dbRowsTotal", rows);
        return new EntityWindow(entity, Instant.parse("2026-12-09T00:00:00Z").plusSeconds(hour * 3600L), f);
    }

    @Test
    void anExtremeWindowScoresHighAndNormalOnesStayBelowTheThreshold() {
        List<EntityWindow> windows = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            windows.add(window("user" + i, 9 + i % 8, i % 3, 100 + i * 5));   // 0-2 failed logins, 100-295 rows
        }
        windows.add(window("jdoe", 3, 187, 18_400));

        List<ScoredWindow> scored = scorer.score(windows);

        ScoredWindow attack = scored.get(scored.size() - 1);
        assertEquals("jdoe", attack.entity());
        assertEquals(1.0, attack.score());
        assertTrue(attack.top().stream().anyMatch(r -> r.name().equals("dbRowsTotal")), attack.top().toString());
        assertTrue(attack.top().stream().anyMatch(r -> r.name().equals("failedLogins")), attack.top().toString());

        for (ScoredWindow normal : scored.subList(0, scored.size() - 1)) {
            assertTrue(normal.score() < 0.6, normal.entity() + " scored " + normal.score());
        }
    }

    @Test
    void scoresStayBetweenZeroAndOne() {
        List<EntityWindow> windows = List.of(window("a", 1, 0, 0), window("b", 2, 1_000_000, 1e12));
        for (ScoredWindow s : scorer.score(windows)) {
            assertTrue(s.score() >= 0.0 && s.score() <= 1.0, "score " + s.score());
        }
    }

    @Test
    void aSingleWindowIsNeverAnomalous() {
        // With one window the typical value is the value itself
        assertEquals(0.0, scorer.score(List.of(window("a", 1, 50, 5000))).get(0).score());
    }

    @Test
    void noWindowsGivesNoScores() {
        assertEquals(0, scorer.score(List.of()).size());
    }
}
