package com.threattrace.backend.incident.service;

import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.incident.dto.IncidentDetail;
import org.junit.jupiter.api.Test;

import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncidentServiceTest {

    @Test
    void fallbackTimelineIdIsStableAndReorderingIndependent() {
        Alert alert = alert("RECONNAISSANCE", "WEB_SCAN",
                Instant.parse("2026-12-18T09:05:00Z"));

        String first = IncidentService.deterministicTimelineId(alert);
        String second = IncidentService.deterministicTimelineId(alert);

        assertEquals(first, second);
        assertTrue(first.startsWith("timeline-"));
    }

    @Test
    void indistinguishableFallbackRecordsCollideByAvailableAttributes() {
        Alert first = alert("RECONNAISSANCE", "WEB_SCAN",
                Instant.parse("2026-12-18T09:05:00Z"));
        Alert second = alert("RECONNAISSANCE", "WEB_SCAN",
                Instant.parse("2026-12-18T09:05:00Z"));

        assertEquals(
                IncidentService.deterministicTimelineId(first),
                IncidentService.deterministicTimelineId(second));

        second.setRuleName("BRUTE_FORCE");
        assertFalse(IncidentService.deterministicTimelineId(first)
                .equals(IncidentService.deterministicTimelineId(second)));
    }

    @Test
    void timelineSortPlacesNullTimestampsLast() {
        Alert dated = alert("RECONNAISSANCE", "WEB_SCAN",
                Instant.parse("2026-12-18T09:05:00Z"));
        Alert missing = alert("CREDENTIAL_ACCESS", "BRUTE_FORCE", null);

        List<Alert> alerts = new ArrayList<>(Arrays.asList(missing, dated));
        alerts.sort(IncidentService.timelineComparator());

        assertEquals(dated, alerts.get(0));
        assertEquals(missing, alerts.get(1));
    }

    @Test
    void stageDtoDoesNotExposeEventIdsForAlertRelationships() {
        List<String> names = Arrays.stream(IncidentDetail.StageEntry.class.getRecordComponents())
                .map(RecordComponent::getName)
                .toList();

        assertTrue(names.contains("relatedAlertIds"));
        assertFalse(names.contains("relatedEventIds"));
    }

    private static Alert alert(String stage, String ruleName, Instant eventTime) {
        Alert alert = new Alert();
        alert.setStage(stage);
        alert.setRuleName(ruleName);
        alert.setEventTime(eventTime);
        alert.setSeverity("HIGH");
        alert.setTitle("Test alert");
        alert.setDescription("Test description");
        alert.setUsername("jdoe");
        alert.setSourceIp("203.0.113.10");
        alert.setHost("server-1");
        return alert;
    }
}
