package com.threattrace.backend.ml;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds one feature row per entity per UTC hour. Same definitions as the Python service:
 *
 *  entity          username (AUTH, DATABASE, ENDPOINT events) or source IP (WEB events); cloud events are skipped
 *  failedLogins    LOGIN_FAILED count              successLogins   LOGIN_SUCCESS count
 *  failedRatio     failed / (failed + success)     distinctSrcIps  distinct source IPs seen in AUTH and WEB events
 *  distinctHosts   distinct hosts in ENDPOINT events
 *  dbRowsTotal     sum of rows read by DATABASE events
 *  web404Count     404 responses (WEB events)
 *  offHours        1 when the window starts before 06:00 or from 22:00 UTC
 */
@Component
public class FeatureBuilder {

    public static final List<String> FEATURES = List.of(
            "failedLogins", "successLogins", "failedRatio", "distinctHosts",
            "distinctSrcIps", "dbRowsTotal", "web404Count", "offHours");

    private static final class Acc {
        double failed, success, dbRows, web404;
        final Set<String> hosts = new HashSet<>();
        final Set<String> ips = new HashSet<>();
    }

    public List<EntityWindow> build(List<SecurityEvent> events) {

        Map<String, Map<Instant, Acc>> byEntity = new LinkedHashMap<>();

        for (SecurityEvent e : events) {

            if (e.getTimestamp() == null || e.getSourceType() == null) {
                continue;
            }

            String entity;
            switch (e.getSourceType()) {
                case "WEB" -> entity = e.getSrcIp();
                case "AUTH", "DATABASE", "ENDPOINT" -> entity = e.getUser();
                default -> entity = null;
            }
            if (entity == null || entity.isBlank()) {
                continue;
            }

            Instant window = e.getTimestamp().truncatedTo(ChronoUnit.HOURS);
            Acc acc = byEntity.computeIfAbsent(entity, k -> new LinkedHashMap<>())
                    .computeIfAbsent(window, k -> new Acc());

            switch (e.getSourceType()) {
                case "AUTH" -> {
                    if ("LOGIN_FAILED".equals(e.getEventType())) {
                        acc.failed++;
                        if (e.getSrcIp() != null) acc.ips.add(e.getSrcIp());
                    } else if ("LOGIN_SUCCESS".equals(e.getEventType())) {
                        acc.success++;
                        if (e.getSrcIp() != null) acc.ips.add(e.getSrcIp());
                    }
                }
                case "WEB" -> {
                    if (e.getSrcIp() != null) acc.ips.add(e.getSrcIp());
                    if (e.getStatusCode() != null && e.getStatusCode() == 404) acc.web404++;
                }
                case "DATABASE" -> {
                    if (e.getRowsCount() != null) acc.dbRows += e.getRowsCount();
                }
                case "ENDPOINT" -> {
                    if (e.getHost() != null) acc.hosts.add(e.getHost());
                }
                case "CLOUD" -> { }
                default -> { }
            }
        }

        List<EntityWindow> out = new ArrayList<>();

        for (Map.Entry<String, Map<Instant, Acc>> entity : byEntity.entrySet()) {
            for (Map.Entry<Instant, Acc> w : entity.getValue().entrySet()) {

                Acc a = w.getValue();
                double total = a.failed + a.success;
                int hour = w.getKey().atZone(ZoneOffset.UTC).getHour();

                Map<String, Double> f = new LinkedHashMap<>();
                f.put("failedLogins", a.failed);
                f.put("successLogins", a.success);
                f.put("failedRatio", total == 0 ? 0.0 : a.failed / total);
                f.put("distinctHosts", (double) a.hosts.size());
                f.put("distinctSrcIps", (double) a.ips.size());
                f.put("dbRowsTotal", a.dbRows);
                f.put("web404Count", a.web404);
                f.put("offHours", (hour < 6 || hour >= 22) ? 1.0 : 0.0);

                out.add(new EntityWindow(entity.getKey(), w.getKey(), f));
            }
        }

        out.sort(Comparator.comparing(EntityWindow::entity).thenComparing(EntityWindow::windowStart));
        return out;
    }
}
