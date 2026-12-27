package com.threattrace.backend.ml;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.threattrace.backend.support.Fixtures.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

class FeatureBuilderTest {

    private final FeatureBuilder builder = new FeatureBuilder();

    private EntityWindow find(List<EntityWindow> windows, String entity, int hourOffset) {
        return windows.stream()
                .filter(w -> w.entity().equals(entity) && w.windowStart().equals(T0.plusSeconds(hourOffset * 3600L)))
                .findFirst().orElseThrow(() -> new AssertionError("no window " + entity + " +" + hourOffset + "h"));
    }

    @Test
    void authEventsAreCountedPerUserAndHour() {
        List<SecurityEvent> events = List.of(
                failedLogin("jdoe", "203.0.113.45", 1),
                failedLogin("jdoe", "203.0.113.45", 2),
                failedLogin("jdoe", "198.51.100.7", 3),
                successLogin("jdoe", "203.0.113.45", 20));

        EntityWindow w = find(builder.build(events), "jdoe", 0);

        assertEquals(3.0, w.features().get("failedLogins"));
        assertEquals(1.0, w.features().get("successLogins"));
        assertEquals(0.75, w.features().get("failedRatio"));
        assertEquals(2.0, w.features().get("distinctSrcIps"));
        assertEquals(1.0, w.features().get("offHours"));      // 01:00 UTC is off hours
    }

    @Test
    void webTrafficIsCountedPerIpAndOnlyFourOhFours() {
        List<SecurityEvent> events = new ArrayList<>();
        for (int i = 0; i < 12; i++) events.add(web404("203.0.113.45", i));
        SecurityEvent ok = event("WEB_REQUEST", "WEB", 3);
        ok.setSrcIp("203.0.113.45");
        ok.setStatusCode(200);
        events.add(ok);

        EntityWindow w = find(builder.build(events), "203.0.113.45", 0);

        assertEquals(12.0, w.features().get("web404Count"));
        assertEquals(1.0, w.features().get("distinctSrcIps"));
    }

    @Test
    void databaseRowsAreSummedAndEndpointHostsAreDistinct() {
        List<SecurityEvent> events = List.of(
                dbQuery("jdoe", 18_400, 30),
                dbQuery("jdoe", 100, 31),
                endpoint("PROCESS_START", "jdoe", "db-01", "whoami.exe", 40),
                endpoint("REMOTE_LOGIN", "jdoe", "app-02", "sshd", 41),
                endpoint("REMOTE_LOGIN", "jdoe", "app-02", "sshd", 42));

        EntityWindow w = find(builder.build(events), "jdoe", 0);

        assertEquals(18_500.0, w.features().get("dbRowsTotal"));
        assertEquals(2.0, w.features().get("distinctHosts"));
    }

    @Test
    void eachHourIsItsOwnWindowAndDaytimeIsNotOffHours() {
        List<SecurityEvent> events = List.of(
                failedLogin("user01", "10.0.1.11", 0),            // 01:00
                failedLogin("user01", "10.0.1.11", 9 * 60 + 5));  // 10:05

        List<EntityWindow> windows = builder.build(events);

        assertEquals(2, windows.size());
        assertEquals(1.0, find(windows, "user01", 0).features().get("offHours"));
        assertEquals(0.0, find(windows, "user01", 9).features().get("offHours"));
    }

    @Test
    void lateEveningCountsAsOffHours() {
        EntityWindow w = builder.build(List.of(failedLogin("user01", "10.0.1.11", 21 * 60 + 30))).get(0);   // 22:30
        assertEquals(1.0, w.features().get("offHours"));
    }

    @Test
    void cloudEventsAndEventsWithoutAnEntityAreSkipped() {
        List<SecurityEvent> events = List.of(
                cloud("AddUserToGroup", "jdoe", "Domain-Admins", 5),
                event("WEB_REQUEST", "WEB", 6));    // web event without an IP

        assertEquals(0, builder.build(events).size());
    }
}
