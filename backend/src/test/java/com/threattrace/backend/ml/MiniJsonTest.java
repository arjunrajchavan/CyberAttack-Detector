package com.threattrace.backend.ml;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MiniJsonTest {

    @Test
    void writesObjectsArraysAndEscapes() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("entity", "j\"doe\n");
        m.put("n", 18400.0);
        m.put("ratio", 0.75);
        m.put("list", List.of(1, 2));
        m.put("none", null);

        assertEquals("{\"entity\":\"j\\\"doe\\n\",\"n\":18400,\"ratio\":0.75,\"list\":[1,2],\"none\":null}",
                MiniJson.write(m));
    }

    @Test
    void readsTheMlServiceAnswer() {
        String body = "{ \"results\": [ { \"entity\": \"jdoe\", \"windowStart\": \"2026-12-09T03:00:00Z\", \"score\": 1.0,"
                + " \"topFeatures\": [ { \"name\": \"dbRowsTotal\", \"observed\": 18400, \"baseline\": 21.4 } ] } ],"
                + " \"ok\": true, \"x\": null, \"e\": 1e2 }";

        Object parsed = MiniJson.parse(body);

        assertTrue(parsed instanceof Map);
        Map<?, ?> root = (Map<?, ?>) parsed;
        List<?> results = (List<?>) root.get("results");
        Map<?, ?> first = (Map<?, ?>) results.get(0);
        assertEquals("jdoe", first.get("entity"));
        assertEquals(1.0, first.get("score"));
        Map<?, ?> feature = (Map<?, ?>) ((List<?>) first.get("topFeatures")).get(0);
        assertEquals(18400.0, feature.get("observed"));
        assertEquals(21.4, feature.get("baseline"));
        assertEquals(Boolean.TRUE, root.get("ok"));
        assertNull(root.get("x"));
        assertEquals(100.0, root.get("e"));
    }

    @Test
    void roundTripKeepsUnicodeAndEscapes() {
        String text = "caf\u00e9 \"quoted\" \\ back\tslash";
        assertEquals(text, MiniJson.parse(MiniJson.write(text)));
    }

    @Test
    void badJsonIsRejected() {
        boolean failed = false;
        try {
            MiniJson.parse("{\"a\": ");
        } catch (IllegalArgumentException ex) {
            failed = true;
        }
        assertTrue(failed);
    }
}
