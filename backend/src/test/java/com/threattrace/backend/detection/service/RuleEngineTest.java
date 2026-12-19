package com.threattrace.backend.detection.service;

import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.threattrace.backend.support.Fixtures.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleEngineTest {

    private final RuleEngine engine = new RuleEngine(null);   // detect() needs no database

    private List<Alert> byRule(List<Alert> alerts, String rule) {
        return alerts.stream().filter(a -> rule.equals(a.getRuleName())).toList();
    }

    private List<SecurityEvent> failures(String user, String ip, int count, int startMinute, int stepMinutes) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            events.add(failedLogin(user, ip, startMinute + i * stepMinutes));
        }
        return events;
    }

    // ---------- brute force ----------

    @Test
    void bruteForceFiresAtFiveFailuresInTenMinutes() {
        List<Alert> alerts = engine.detect(failures("jdoe", "203.0.113.45", 5, 0, 1));

        List<Alert> hits = byRule(alerts, "BRUTE_FORCE");
        assertEquals(1, hits.size());
        assertEquals("HIGH", hits.get(0).getSeverity());
        assertEquals("CREDENTIAL_ACCESS", hits.get(0).getStage());
        assertEquals("T1110", hits.get(0).getMitreTag());
        assertEquals("jdoe", hits.get(0).getUsername());
        assertEquals("203.0.113.45", hits.get(0).getSourceIp());
    }

    @Test
    void fourFailuresDoNotFire() {
        assertEquals(0, byRule(engine.detect(failures("jdoe", "203.0.113.45", 4, 0, 1)), "BRUTE_FORCE").size());
    }

    @Test
    void fiveFailuresSpreadOverTwentyMinutesDoNotFire() {
        // 4 minutes apart: 16 minutes in total, never 5 inside one 10 minute window
        assertEquals(0, byRule(engine.detect(failures("msmith", "10.0.4.21", 5, 0, 4)), "BRUTE_FORCE").size());
    }

    @Test
    void descriptionCarriesTheTrueCount() {
        List<Alert> hits = byRule(engine.detect(failures("jdoe", "203.0.113.45", 187, 0, 0)), "BRUTE_FORCE");
        assertEquals(1, hits.size());
        assertTrue(hits.get(0).getDescription().startsWith("187 failed logins"), hits.get(0).getDescription());
    }

    @Test
    void twoSeparateBurstsGiveTwoAlerts() {
        List<SecurityEvent> events = failures("jdoe", "203.0.113.45", 5, 0, 1);
        events.addAll(failures("jdoe", "203.0.113.45", 5, 120, 1));
        assertEquals(2, byRule(engine.detect(events), "BRUTE_FORCE").size());
    }

    @Test
    void loginAfterBruteForceIsCritical() {
        List<SecurityEvent> events = failures("jdoe", "203.0.113.45", 6, 0, 1);
        events.add(successLogin("jdoe", "203.0.113.45", 25));

        List<Alert> hits = byRule(engine.detect(events), "LOGIN_AFTER_BRUTE_FORCE");
        assertEquals(1, hits.size());
        assertEquals("CRITICAL", hits.get(0).getSeverity());
        assertEquals("INITIAL_ACCESS", hits.get(0).getStage());
    }

    @Test
    void loginByAnotherUserOrTooLateIsNotReported() {
        List<SecurityEvent> other = failures("jdoe", "203.0.113.45", 6, 0, 1);
        other.add(successLogin("someone-else", "203.0.113.45", 25));
        assertEquals(0, byRule(engine.detect(other), "LOGIN_AFTER_BRUTE_FORCE").size());

        List<SecurityEvent> late = failures("jdoe", "203.0.113.45", 6, 0, 1);
        late.add(successLogin("jdoe", "203.0.113.45", 5 + 61 + 1));   // more than 1 hour after the burst
        assertEquals(0, byRule(engine.detect(late), "LOGIN_AFTER_BRUTE_FORCE").size());
    }

    // ---------- web scan ----------

    @Test
    void webScanNeedsThirtyNotFoundsInTenMinutes() {
        List<SecurityEvent> thirty = new ArrayList<>();
        List<SecurityEvent> twentyNine = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            thirty.add(web404("203.0.113.45", i / 10));
            if (i < 29) twentyNine.add(web404("203.0.113.45", i / 10));
        }
        assertEquals(1, byRule(engine.detect(thirty), "WEB_SCAN").size());
        assertEquals(0, byRule(engine.detect(twentyNine), "WEB_SCAN").size());
    }

    // ---------- privilege escalation ----------

    @Test
    void addingAUserToAnAdminGroupIsPrivilegeEscalation() {
        List<Alert> hits = byRule(engine.detect(List.of(cloud("AddUserToGroup", "jdoe", "Domain-Admins", 0))),
                "ADMIN_GROUP_CHANGE");
        assertEquals(1, hits.size());
        assertEquals("PRIVILEGE_ESCALATION", hits.get(0).getStage());
        assertEquals("T1098", hits.get(0).getMitreTag());
    }

    @Test
    void addingAUserToAnOrdinaryGroupIsIgnored() {
        assertEquals(0, byRule(engine.detect(List.of(cloud("AddUserToGroup", "jdoe", "Developers", 0))),
                "ADMIN_GROUP_CHANGE").size());
    }

    // ---------- lateral movement ----------

    @Test
    void remoteLoginsToThreeHostsAreOneLateralMovementAlert() {
        List<SecurityEvent> events = List.of(
                endpoint("REMOTE_LOGIN", "jdoe", "db-01", "sshd", 0),
                endpoint("REMOTE_LOGIN", "jdoe", "app-02", "sshd", 1),
                endpoint("REMOTE_LOGIN", "jdoe", "fs-03", "sshd", 2));

        List<Alert> hits = byRule(engine.detect(events), "LATERAL_MOVEMENT");
        assertEquals(1, hits.size());
        assertTrue(hits.get(0).getDescription().contains("3 different hosts"), hits.get(0).getDescription());
        assertEquals("db-01,app-02,fs-03", hits.get(0).getHosts());
    }

    @Test
    void oneHostIsNotLateralMovement() {
        List<SecurityEvent> events = List.of(
                endpoint("REMOTE_LOGIN", "jdoe", "db-01", "sshd", 0),
                endpoint("REMOTE_LOGIN", "jdoe", "db-01", "sshd", 5));
        assertEquals(0, byRule(engine.detect(events), "LATERAL_MOVEMENT").size());
    }

    // ---------- suspicious process ----------

    @Test
    void credentialDumpingToolIsFlaggedWhateverThePathStyle() {
        for (String path : new String[]{"mimikatz.exe", "C:\\Tools\\mimikatz.exe", "/opt/x/mimikatz.exe", "C:\\Tools/x\\MIMIKATZ.EXE"}) {
            List<Alert> hits = byRule(
                    engine.detect(List.of(endpoint("PROCESS_START", "jdoe", "db-01", path, 0))),
                    "SUSPICIOUS_PROCESS");
            assertEquals(1, hits.size(), path);
            assertEquals("T1003", hits.get(0).getMitreTag());
        }
    }

    @Test
    void ordinaryProcessIsIgnored() {
        assertEquals(0, byRule(
                engine.detect(List.of(endpoint("PROCESS_START", "jdoe", "db-01", "notepad.exe", 0))),
                "SUSPICIOUS_PROCESS").size());
    }

    // ---------- bulk read and exfiltration ----------

    @Test
    void bulkReadIsCollectionAtTenThousandRows() {
        List<Alert> hits = byRule(engine.detect(List.of(dbQuery("jdoe", 18_400, 0))), "BULK_DB_READ");
        assertEquals(1, hits.size());
        assertEquals("COLLECTION", hits.get(0).getStage());
        assertEquals("CRITICAL", hits.get(0).getSeverity());

        assertEquals(0, byRule(engine.detect(List.of(dbQuery("jdoe", 9_999, 0))), "BULK_DB_READ").size());
    }

    @Test
    void outboundTransferIsExfiltration() {
        List<Alert> hits = byRule(
                engine.detect(List.of(endpoint("OUTBOUND_TRANSFER", "jdoe", "db-01", "rclone.exe", 0))),
                "DATA_EXFILTRATION");
        assertEquals(1, hits.size());
        assertEquals("EXFILTRATION", hits.get(0).getStage());
        assertEquals("T1048", hits.get(0).getMitreTag());
    }

    // ---------- a normal day ----------

    @Test
    void aNormalDayRaisesNothing() {
        List<SecurityEvent> events = new ArrayList<>();
        events.addAll(failures("user01", "10.0.1.11", 3, 0, 2));      // a few typos
        events.add(successLogin("user01", "10.0.1.11", 10));
        for (int i = 0; i < 3; i++) events.add(web404("10.0.1.12", i));
        events.add(dbQuery("user02", 450, 30));
        events.add(endpoint("PROCESS_START", "user03", "app-01", "chrome.exe", 40));
        events.add(endpoint("REMOTE_LOGIN", "user03", "app-01", "sshd", 41));

        assertEquals(0, engine.detect(events).size());
    }
}
