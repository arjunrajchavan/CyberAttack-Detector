package com.threattrace.backend;

import com.threattrace.backend.detection.controller.AlertController;
import com.threattrace.backend.detection.dto.AlertResponse;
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
import com.threattrace.backend.run.dto.RiskSampleResponse;
import com.threattrace.backend.stats.controller.StatsController;
import com.threattrace.backend.stats.dto.StatsResponse;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Whole backend with a real (in-memory) database: replay a small simulator run and read everything back
 * through the controllers. The ML service is switched off, so the built-in fallback scorer is used.
 */
@SpringBootTest(properties = {
        "threattrace.ml.enabled=false",
        "spring.datasource.url=jdbc:h2:mem:e2e;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop"
})
@AutoConfigureMockMvc
class EndToEndTest {

    @Autowired IngestionController ingestion;
    @Autowired AlertController alerts;
    @Autowired IncidentController incidents;
    @Autowired ActionController actions;
    @Autowired EventController events;
    @Autowired StatsController stats;
    @Autowired RunController runs;
    @Autowired MockMvc mockMvc;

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
        List<AlertResponse> alertRecords = alerts.getAlerts(runId, null);
        assertEquals(8, alertRecords.size());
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
        assertTrue(d.timeline().stream().allMatch(entry -> entry.stageId() != null
                && entry.relatedAlertIds().contains(entry.id())));
        assertTrue(d.stages().stream().allMatch(stage -> !stage.relatedAlertIds().isEmpty()));
        assertFalse(d.actions().isEmpty());
        assertEquals(s.id(), alertRecords.get(0).incidentId());
        assertTrue(d.correlationConfidence() != null && d.correlationConfidence() > 0 && d.correlationConfidence() <= 100);
        assertFalse(d.affectedAssets().isEmpty());
        assertTrue(alertRecords.stream()
                .flatMap(alert -> Stream.concat(
                        Stream.of(alert.host()),
                        alert.hosts() == null ? Stream.empty() : Arrays.stream(alert.hosts().split(","))))
                .filter(host -> host != null && !host.isBlank())
                .map(String::trim)
                .allMatch(d.affectedAssets()::contains));

        GraphResponse g = incidents.graph(s.id());
        assertTrue(g.nodes().size() >= 5);
        assertTrue(g.edges().size() >= 5);
        assertTrue(g.edges().stream().allMatch(edge -> edge.stageId() != null
                && edge.relatedAlertId() != null));
        assertTrue(g.nodes().stream().allMatch(node -> !node.relatedStageIds().isEmpty()
                && !node.relatedAlertIds().isEmpty()));

        // analyst workflow
        IncidentDetail updated = incidents.update(s.id(), new IncidentUpdateRequest("INVESTIGATING", "checking jdoe"));
        assertEquals("INVESTIGATING", updated.status());

        ActionItem first = d.actions().get(0);
        ActionItem approved = actions.approve(s.id(), UUID.fromString(first.id()));
        assertEquals("APPROVED", approved.status());
        assertEquals("APPROVED", incidents.detail(s.id()).actions().get(0).status());

        // events, stats, runs
        assertEquals(lines.size(), events.search(runId, null, null, null, null, "oldest", 0, 10).totalElements());
        assertTrue(events.search(runId, "jdoe", null, null, null, "oldest", 0, 10).totalElements() > 0);
        var firstNewest = events.search(runId, null, null, null, null, "newest", 0, 1);
        var secondNewest = events.search(runId, null, null, null, null, "newest", 1, 1);
        assertEquals(lines.size(), firstNewest.totalElements());
        assertTrue(firstNewest.content().get(0).getTimestamp()
                .compareTo(secondNewest.content().get(0).getTimestamp()) >= 0);
        var day = d.timeline().get(0).timestamp().atZone(java.time.ZoneOffset.UTC).toLocalDate();
        assertEquals(lines.size(), events.search(runId, null, null, day, day, "oldest", 0, 20).totalElements());

        StatsResponse st = stats.stats(runId);
        assertEquals(1, st.incidents());
        assertEquals(1, st.activeIncidents());
        assertEquals(1, st.criticalIncidents());
        assertEquals(s.riskScore(), st.highestRisk());
        assertEquals(8, st.alerts());
        assertEquals(lines.size(), st.normalizedEvents());
        assertTrue(st.correlatedEvents() > 0 && st.correlatedEvents() <= lines.size());

        assertTrue(runs.list().stream().anyMatch(x -> x.runId().equals(runId)
                && x.alerts() == 8 && x.normalizedEvents() == lines.size()));
        List<RiskSampleResponse> riskSamples = runs.riskSamples(runId);
        assertEquals(1, riskSamples.size());
        assertEquals(s.riskScore(), riskSamples.get(0).riskScore());
        assertEquals("FALLBACK", riskSamples.get(0).anomalySource());
        assertEquals(1, riskSamples.get(0).incidentCount());
        assertTrue(riskSamples.get(0).observedAt() != null);

        mockMvc.perform(get("/api/v1/runs/{runId}/risk-samples", runId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].riskScore").value(s.riskScore()))
                .andExpect(jsonPath("$[0].anomalySource").value("FALLBACK"));
        mockMvc.perform(get("/api/v1/alerts").param("runId", runId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].incidentId").value(s.id().toString()))
                .andExpect(jsonPath("$[0].source").exists())
                .andExpect(jsonPath("$[0].risk").isNumber())
                .andExpect(jsonPath("$[0].status").value("CORRELATED"))
                .andExpect(jsonPath("$[0].ruleId").exists());
        mockMvc.perform(get("/api/v1/incidents/{id}", s.id()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stages[0].id").value("01"))
                .andExpect(jsonPath("$.stages[0].risk").isNumber())
                .andExpect(jsonPath("$.stages[0].source").exists())
                .andExpect(jsonPath("$.stages[0].relatedAlertIds[0]").exists())
                .andExpect(jsonPath("$.affectedAssets[0]").exists())
                .andExpect(jsonPath("$.correlationConfidence").isNumber())
                .andExpect(jsonPath("$.timeline[0].stageId").exists())
                .andExpect(jsonPath("$.timeline[0].source").exists())
                .andExpect(jsonPath("$.actions[0].text").exists());
        mockMvc.perform(get("/api/v1/stats").param("runId", runId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeIncidents").value(1))
                .andExpect(jsonPath("$.highestRisk").value(s.riskScore()))
                .andExpect(jsonPath("$.normalizedEvents").value(lines.size()))
                .andExpect(jsonPath("$.correlatedEvents").isNumber());
        mockMvc.perform(get("/api/v1/incidents/{id}/graph", s.id()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.edges[0].relatedAlertId").exists())
                .andExpect(jsonPath("$.edges[0].stageId").exists());
        mockMvc.perform(get("/api/v1/events")
                        .param("runId", runId)
                        .param("from", day.toString())
                        .param("to", day.toString())
                        .param("sortOrder", "newest")
                        .param("page", "0")
                        .param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.page").value(0))
                .andExpect(jsonPath("$.totalElements").value(lines.size()))
                .andExpect(jsonPath("$.availableFilters.sources[0]").exists());
    }

    @Test
    void replayingTheSameRunDoesNotDuplicateIncidents() throws Exception {
        String runId = "e2e-again-" + UUID.randomUUID();
        List<String> lines = demoLines();

        ingestion.ingestRawLogs(new RawLogBatchRequest(runId, lines));
        IngestionController.BatchIngestionResponse second =
                ingestion.ingestRawLogs(new RawLogBatchRequest(runId, lines));

        assertEquals(1, second.incidents());
        assertEquals(1, incidents.list(runId).size());
        assertEquals(2, runs.riskSamples(runId).size());
    }

    @Test
    void runWithoutIncidentsPersistsUnavailableRiskWithoutInventingAScore() throws Exception {
        String runId = "e2e-no-incident-" + UUID.randomUUID();
        String singleWebEvent = demoLines().get(0);
        String requestBody = "{\"runId\":\"" + runId + "\",\"rawLogs\":[\""
                + singleWebEvent.replace("\\", "\\\\").replace("\"", "\\\"") + "\"]}";

        mockMvc.perform(post("/api/v1/ingest/raw/batch")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.runId").value(runId))
                .andExpect(jsonPath("$.stored").value(1))
                .andExpect(jsonPath("$.alerts").value(0))
                .andExpect(jsonPath("$.incidents").value(0));

        List<RiskSampleResponse> samples = runs.riskSamples(runId);
        assertEquals(1, samples.size());
        assertTrue(samples.get(0).observedAt() != null);
        assertNull(samples.get(0).riskScore());
        assertEquals("NONE", samples.get(0).anomalySource());
        assertEquals(0, samples.get(0).incidentCount());
        mockMvc.perform(get("/api/v1/runs/{runId}/risk-samples", runId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].observedAt").exists())
                .andExpect(jsonPath("$[0].riskScore").value(nullValue()))
                .andExpect(jsonPath("$[0].anomalySource").value("NONE"))
                .andExpect(jsonPath("$[0].incidentCount").value(0));
    }
}
