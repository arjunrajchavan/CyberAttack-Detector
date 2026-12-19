
package com.threattrace.backend.normalizer.service;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.normalizer.parser.AuthLogParser;
import com.threattrace.backend.normalizer.parser.SimulatorLogParser;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class NormalizerServiceTest {

    // Existing test 1
    @Test
    void shouldNormalizeFailedLoginLog() {

        AuthLogParser parser = new AuthLogParser();

        NormalizerService service =
                new NormalizerService(List.of(parser));

        String rawLog =
                "2026-12-12T09:00:00Z vpn-gw sshd[812]: Failed password for admin from 192.168.1.10 port 22 ssh2";

        Optional<SecurityEvent> result =
                service.normalize(rawLog);

        assertTrue(result.isPresent());

        SecurityEvent event = result.orElseThrow();

        assertEquals("AUTH", event.getSourceType());
        assertEquals("LOGIN_FAILED", event.getEventType());
        assertEquals("admin", event.getUser());
        assertEquals("192.168.1.10", event.getSrcIp());
        assertEquals("FAILURE", event.getOutcome());
        assertEquals("vpn-gw", event.getHost());
    }

    // Existing test 2
    @Test
    void shouldSkipMalformedLogsInBatch() {

        AuthLogParser parser = new AuthLogParser();

        NormalizerService service =
                new NormalizerService(List.of(parser));

        List<String> logs = List.of(
                "2026-12-12T09:00:00Z vpn-gw sshd[812]: Failed password for admin from 192.168.1.10 port 22 ssh2",
                "2026-12-12T09:01:00Z vpn-gw sshd[812]: Failed password for admin from invalid-ip",
                "Failed password for admin from 192.168.1.10 port 22 ssh2"
        );

        NormalizerService.NormalizationResult result =
                service.normalizeBatch(logs, "RUN-001");

        assertEquals(1, result.events().size());
        assertEquals(2, result.skipped());

        assertEquals(
                "RUN-001",
                result.events().get(0).getRunId()
        );
    }

    // New test 1: AUTH
    @Test
    void shouldParseSimulatorAuthLog() {

        SimulatorLogParser parser = new SimulatorLogParser();

        SecurityEvent event = parser.parse(
                "AUTH 2026-12-09T01:16:26Z vpn-gw sshd[546]: Failed password for msmith from 10.0.4.21 port 22 ssh2"
        );

        assertEquals("AUTH", event.getSourceType());
        assertEquals("LOGIN_FAILED", event.getEventType());
        assertEquals("msmith", event.getUser());
        assertEquals("10.0.4.21", event.getSrcIp());
        assertEquals("FAILURE", event.getOutcome());
        assertEquals("vpn-gw", event.getHost());
    }

    // New test 2: WEB
    @Test
    void shouldParseSimulatorWebLog() {

        SimulatorLogParser parser = new SimulatorLogParser();

        SecurityEvent event = parser.parse(
                "WEB 203.0.113.45 - - [09/Dec/2026:01:12:00 ] \"GET /test HTTP/1.1\" 404 1779"
        );

        assertEquals("WEB", event.getSourceType());
        assertEquals("WEB_REQUEST", event.getEventType());
        assertEquals("203.0.113.45", event.getSrcIp());
        assertEquals("GET", event.getHttpMethod());
        assertEquals("/test", event.getResource());
        assertEquals(404, event.getStatusCode());
        assertEquals("FAILURE", event.getOutcome());
    }

    // New test 3: ENDPOINT
    @Test
    void shouldParseSimulatorEndpointLog() {

        SimulatorLogParser parser = new SimulatorLogParser();

        SecurityEvent event = parser.parse(
                "ENDPOINT 2026-12-09 02:40:33 HOST=db-01 USER=jdoe PROCESS=ssh.exe ACTION=REMOTE_LOGIN"
        );

        assertEquals("ENDPOINT", event.getSourceType());
        assertEquals("REMOTE_LOGIN", event.getEventType());
        assertEquals("db-01", event.getHost());
        assertEquals("jdoe", event.getUser());
        assertEquals("ssh.exe", event.getProcess());
    }

    // New test 4: DATABASE
    @Test
    void shouldParseSimulatorDatabaseLog() {

        SimulatorLogParser parser = new SimulatorLogParser();

        SecurityEvent event = parser.parse(
                "DATABASE 2026-12-09 03:30:00 DB_USER=jdoe QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400"
        );

        assertEquals("DATABASE", event.getSourceType());
        assertEquals("DATABASE_QUERY", event.getEventType());
        assertEquals("jdoe", event.getUser());
        assertEquals("SELECT * FROM customers", event.getResource());
        assertEquals("SUCCESS", event.getOutcome());
        assertEquals(18400, event.getRowsCount());
    }

    // New test 5: CLOUD
    @Test
    void shouldParseSimulatorCloudLog() {

        SimulatorLogParser parser = new SimulatorLogParser();

        SecurityEvent event = parser.parse(
                "CLOUD 2026-12-09 02:21:00 CLOUD_USER=jdoe ACTION=AddUserToGroup RESOURCE=Domain-Admins STATUS=SUCCESS"
        );

        assertEquals("CLOUD", event.getSourceType());
        assertEquals("AddUserToGroup", event.getEventType());
        assertEquals("jdoe", event.getUser());
        assertEquals("Domain-Admins", event.getResource());
        assertEquals("SUCCESS", event.getOutcome());
    }
}
