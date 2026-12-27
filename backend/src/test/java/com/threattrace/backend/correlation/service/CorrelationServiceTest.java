package com.threattrace.backend.correlation.service;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.ml.AnomalyResult;
import com.threattrace.backend.response.service.ActionRecommender;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.threattrace.backend.support.Fixtures.alert;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CorrelationServiceTest {

    // plan(), cluster() and breakdown() do not use the database
    private final CorrelationService service =
            new CorrelationService(null, null, null, new ActionRecommender(), 0.7, 0.45, 0.30, 0.25);

    private List<Alert> attackChain() {
        return List.of(
                alert("WEB_SCAN", "RECONNAISSANCE", "MEDIUM", null, "203.0.113.45", null, 0),
                alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "jdoe", "203.0.113.45", "vpn-gw", 30),
                alert("LOGIN_AFTER_BRUTE_FORCE", "INITIAL_ACCESS", "CRITICAL", "jdoe", "203.0.113.45", "vpn-gw", 60),
                alert("ADMIN_GROUP_CHANGE", "PRIVILEGE_ESCALATION", "HIGH", "jdoe", null, null, 80),
                alert("LATERAL_MOVEMENT", "LATERAL_MOVEMENT", "HIGH", "jdoe", null, "fs-03", 100),
                alert("BULK_DB_READ", "COLLECTION", "CRITICAL", "jdoe", null, null, 150),
                alert("DATA_EXFILTRATION", "EXFILTRATION", "CRITICAL", "jdoe", null, "db-01", 154));
    }

    // ---------- clustering ----------

    @Test
    void alertsLinkedThroughSharedIpAndUserFormOneIncident() {
        // The web scan only has the IP, the later alerts only have the user:
        // the brute force alert (both) joins them.
        assertEquals(1, service.cluster(attackChain()).size());
    }

    @Test
    void unrelatedEntitiesStaySeparate() {
        List<Alert> alerts = List.of(
                alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "jdoe", "203.0.113.45", "vpn-gw", 0),
                alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "msmith", "10.0.4.21", "vpn-gw", 5));
        assertEquals(2, service.cluster(alerts).size());
    }

    @Test
    void aGapOfMoreThanSixHoursSplitsTheIncident() {
        List<Alert> alerts = List.of(
                alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "jdoe", "203.0.113.45", "vpn-gw", 0),
                alert("BULK_DB_READ", "COLLECTION", "CRITICAL", "jdoe", null, null, 6 * 60 + 1));
        assertEquals(2, service.cluster(alerts).size());
    }

    @Test
    void anEmptyListGivesNoIncidents() {
        assertEquals(0, service.cluster(List.of()).size());
    }

    // ---------- incident and risk ----------

    @Test
    void theFullChainIsACriticalIncidentWithSevenStagesInKillChainOrder() {
        CorrelationService.Draft draft = service.plan("run-1", attackChain(),
                new AnomalyResult("ISOLATION_FOREST", Map.of("jdoe", 1.0), Map.of("jdoe", List.of("dbRowsTotal = 18400 (typical 21)"))))
                .get(0);

        Incident incident = draft.incident();
        assertEquals(100, incident.getRiskScore());
        assertEquals("CRITICAL", incident.getSeverity());
        assertEquals(7, incident.getStageCount());
        assertEquals("RECONNAISSANCE,CREDENTIAL_ACCESS,INITIAL_ACCESS,PRIVILEGE_ESCALATION,LATERAL_MOVEMENT,COLLECTION,EXFILTRATION",
                incident.getStages());
        assertEquals("jdoe", incident.getPrimaryUser());
        assertEquals("203.0.113.45", incident.getPrimaryIp());
        assertEquals(7, incident.getAlertCount());
        assertEquals("ISOLATION_FOREST", incident.getAnomalySource());
        assertEquals("Multi-stage attack on jdoe (7 stages)", incident.getTitle());
        assertTrue(draft.actions().size() >= 5);
    }

    @Test
    void aSingleBruteForceIsOnlyMedium() {
        // 0.75 (HIGH) x 0.7 (not scored) -> factor 0.85 x 0.6 (vpn-gw) x 1.1 (one stage) = 42
        List<Alert> one = List.of(alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "msmith", "10.0.4.21", "vpn-gw", 0));
        Incident incident = service.plan("run-1", one, AnomalyResult.none()).get(0).incident();

        assertEquals(42, incident.getRiskScore());
        assertEquals("MEDIUM", incident.getSeverity());
        assertEquals("NONE", incident.getAnomalySource());
    }

    @Test
    void aHigherAnomalyScoreRaisesTheRisk() {
        List<Alert> one = List.of(alert("BRUTE_FORCE", "CREDENTIAL_ACCESS", "HIGH", "msmith", "10.0.4.21", "vpn-gw", 0));

        int calm = service.plan("r", one, new AnomalyResult("ISOLATION_FOREST", Map.of("msmith", 0.0), Map.of()))
                .get(0).incident().getRiskScore();
        int odd = service.plan("r", one, new AnomalyResult("ISOLATION_FOREST", Map.of("msmith", 1.0), Map.of()))
                .get(0).incident().getRiskScore();

        assertTrue(odd > calm, calm + " -> " + odd);
        // a rule hit is never discounted below half: 0.75 x 0.5 x 0.6 x 1.1 = 25
        assertEquals(25, calm);
        assertEquals(50, odd);
    }

    @Test
    void breakdownMultipliesToTheStoredRisk() {
        CorrelationService.ScoreBreakdown b = service.breakdown(attackChain(), 7, 0.8, "FALLBACK", List.of());
        assertEquals(1.0, b.severityWeight());
        assertEquals(0.9, b.anomalyFactor());
        assertEquals(1.0, b.assetCriticality());
        assertEquals(1.7, b.stageMultiplier());
        assertEquals(100, b.riskScore());   // 1.0 x 0.9 x 1.0 x 1.7 = 1.53, capped at 100
    }

    @Test
    void bucketsMatchTheDocumentedBoundaries() {
        assertEquals("LOW", CorrelationService.bucket(39));
        assertEquals("MEDIUM", CorrelationService.bucket(40));
        assertEquals("MEDIUM", CorrelationService.bucket(64));
        assertEquals("HIGH", CorrelationService.bucket(65));
        assertEquals("HIGH", CorrelationService.bucket(84));
        assertEquals("CRITICAL", CorrelationService.bucket(85));
    }
}
