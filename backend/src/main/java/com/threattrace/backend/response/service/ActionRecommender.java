package com.threattrace.backend.response.service;

import com.threattrace.backend.detection.entity.Alert;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns the alerts of an incident into recommended response steps, most urgent first.
 * These are suggestions: nothing is executed, an analyst approves each one.
 */
@Component
public class ActionRecommender {

    public record Recommendation(String text, String severity) {}

    public List<Recommendation> recommend(List<Alert> alerts) {

        Map<String, String> text = new LinkedHashMap<>();   // step -> severity (same step is only listed once)

        for (Alert a : alerts) {

            String ip = a.getSourceIp();
            String user = a.getUsername();
            String host = a.getHost();

            switch (a.getRuleName() == null ? "" : a.getRuleName()) {
                case "WEB_SCAN" -> {
                    if (ip != null) text.putIfAbsent("Block " + ip + " at the firewall", "HIGH");
                }
                case "BRUTE_FORCE" -> {
                    if (ip != null) text.putIfAbsent("Block " + ip + " at the firewall", "HIGH");
                    if (user != null) text.putIfAbsent("Force a password reset for " + user, "MEDIUM");
                }
                case "LOGIN_AFTER_BRUTE_FORCE" -> {
                    if (user != null) text.put("Disable " + user + " and revoke active sessions", "CRITICAL");
                }
                case "ADMIN_GROUP_CHANGE" -> {
                    if (user != null) {
                        text.putIfAbsent("Review and revert the administrative group change made by " + user, "HIGH");
                    }
                }
                case "LATERAL_MOVEMENT" -> {
                    String hosts = a.getHosts() != null && !a.getHosts().isBlank()
                            ? a.getHosts().replace(",", ", ")
                            : null;
                    text.putIfAbsent(hosts != null
                            ? "Isolate " + hosts + " for forensics"
                            : "Isolate the hosts " + (user != null ? user : "the account") + " logged into remotely, for forensics",
                            "HIGH");
                }
                case "SUSPICIOUS_PROCESS" -> {
                    if (host != null) text.putIfAbsent("Isolate " + host + " and collect memory for forensics", "HIGH");
                }
                case "BULK_DB_READ" -> {
                    if (user != null) {
                        text.putIfAbsent("Restrict " + user + "'s database access and assess what data was read", "CRITICAL");
                    }
                }
                case "DATA_EXFILTRATION" -> {
                    text.putIfAbsent("Block outbound transfers" + (host != null ? " from " + host : "")
                            + " and identify what data left", "CRITICAL");
                }
                default -> { }
            }
        }

        List<Recommendation> out = new ArrayList<>();
        for (Map.Entry<String, String> e : text.entrySet()) {
            out.add(new Recommendation(e.getKey(), e.getValue()));
        }

        // CRITICAL first, then HIGH, MEDIUM; stable inside the same level
        out.sort(Comparator.comparingInt((Recommendation r) -> rank(r.severity())));
        return out;
    }

    private static int rank(String severity) {
        return switch (severity) {
            case "CRITICAL" -> 0;
            case "HIGH" -> 1;
            case "MEDIUM" -> 2;
            default -> 3;
        };
    }
}
