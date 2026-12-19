package com.threattrace.backend;

import com.threattrace.backend.detection.controller.AlertController;
import com.threattrace.backend.incident.controller.IncidentController;
import com.threattrace.backend.incident.dto.ActionItem;
import com.threattrace.backend.incident.dto.GraphResponse;
import com.threattrace.backend.incident.dto.IncidentDetail;
import com.threattrace.backend.incident.dto.IncidentSummary;
import com.threattrace.backend.incident.dto.IncidentUpdateRequest;
import com.threattrace.backend.ingestion.controller.EventController;
import com.threattrace.backend.ingestion.controller.IngestionController;
import com.threattrace.backend.ingestion.dto.RawLogBatchRequest;
import com.threattrace.backend.response.controller.ActionController;
import com.threattrace.backend.run.controller.RunController;
import com.threattrace.backend.stats.controller.StatsController;
import com.threattrace.backend.stats.dto.StatsResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Whole backend with a real (in-memory) database: replay a small simulator run and read everything back
 * through the controllers. The ML service is switched off, so the built-in fallback scorer is used.
 */
@SpringBootTest(properties = {
        "threattrace.ml.enabled=false",
        "spring.datasource.url=jdbc:h2:mem:e2e;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
class EndToEndTest {

    @Autowired IngestionController ingestion;
    @Autowired AlertController alerts;
    @Autowired IncidentController incidents;
    @Autowired ActionController actions;
    @Autowired EventController events;
    @Autowired StatsController stats;
    @Autowired RunController runs;

    private static List<String> demoLines() throws Exception {
        try (InputStream in = EndToEndTest.class.getResourceAsStream("/demo-run.txt")) {
            return new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).lines()
                    .filter(l -> !l.isBlank()).collect(Collectors.toList());
        }
    }

    @Test
    void replayDetectsOneMultiStageIncident() throws Exception {
        String runId = "e2e-" + UUID.randomUUID();
        List<String> lines = demoLines();

        IngestionController.BatchIngestionResponse r =
                ingestion.ingestRawLogs(new RawLogBatchRequest(runId, lines));

        assertEquals(lines.size(), r.stored());
        assertEquals(0, r.skipped());
        assertEquals(8, r.alerts());
        assertEquals(1, r.incidents());

        // alerts
        assertEquals(8, alerts.getAlerts(runId, null).size());
        assertTrue(alerts.getAlerts(runId, "CRITICAL").size() >= 1);

        // incident list + detail
        List<IncidentSummary> list = incidents.list(runId);
        assertEquals(1, list.size());
        IncidentSummary s = list.get(0);
        assertEquals(100, s.riskScore());
        assertEquals("CRITICAL", s.severity());
        assertEquals("jdoe", s.primaryUser());

        IncidentDetail d = incidents.detail(s.id());
        assertEquals(8, d.timeline().size());
        assertEquals(7, d.stages().size());
        assertFalse(d.actions().isEmpty());

        GraphResponse g = incidents.graph(s.id());
        assertTrue(g.nodes().size() >= 5);
        assertTrue(g.edges().size() >= 5);

        // analyst workflow
        IncidentDetail updated = incidents.update(s.id(), new IncidentUpdateRequest("INVESTIGATING", "checking jdoe"));
        assertEquals("INVESTIGATING", updated.status());

        ActionItem first = d.actions().get(0);
        ActionItem approved = actions.approve(s.id(), UUID.fromString(first.id()));
        assertEquals("APPROVED", approved.status());
        assertEquals("APPROVED", incidents.detail(s.id()).actions().get(0).status());

        // events, stats, runs
        assertEquals(lines.size(), events.search(runId, null, null, 0, 10).totalElements());
        assertTrue(events.search(runId, "jdoe", null, 0, 10).totalElements() > 0);

        StatsResponse st = stats.stats(runId);
        assertEquals(1, st.incidents());
        assertEquals(1, st.criticalIncidents());
        assertEquals(8, st.alerts());

        assertTrue(runs.list().stream().anyMatch(x -> x.runId().equals(runId) && x.alerts() == 8));
    }

    @Test
    void replayingTheSameRunDoesNotDuplicateIncidents() throws Exception {
        String runId = "e2e-again-" + UUID.randomUUID();
        List<String> lines = demoLines();

        ingestion.ingestRawLogs(new RawLogBatchRequest(runId, lines));
        IngestionController.BatchIngestionResponse second =
                ingestion.ingestRawLogs(new RawLogBatchRequest(runId, lines));

        assertEquals(lines.size(), events.search(runId, null, null, 0, 10).totalElements());
        assertEquals(8, alerts.getAlerts(runId, null).size());
        assertEquals(1, second.incidents());
        assertEquals(1, incidents.list(runId).size());
        assertEquals(lines.size(), stats.stats(runId).events());
        assertEquals(8, stats.stats(runId).alerts());
    }
}
