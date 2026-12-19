package com.threattrace.backend.detection.service;

import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.detection.repository.AlertRepository;
import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class RuleEngine {

    // A "burst" is a run of events where no two neighbours are further apart than BURST_GAP.
    private static final Duration BURST_GAP = Duration.ofMinutes(10);
    // The threshold must be reached inside this window to count as an attack.
    private static final Duration WINDOW = Duration.ofMinutes(10);
    private static final Duration SUCCESS_AFTER = Duration.ofHours(1);
    private static final Duration LATERAL_WINDOW = Duration.ofHours(6);

    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final int WEB_SCAN_THRESHOLD = 30;
    private static final long BULK_ROWS_THRESHOLD = 10_000;
    private static final int MAX_DESCRIPTION = 1000;

    private static final Set<String> SUSPICIOUS_PROCESSES = Set.of(
            "mimikatz.exe", "procdump.exe", "procdump64.exe",
            "secretsdump.py", "lazagne.exe", "nanodump.exe"
    );

    // Tools that are normally used to copy data out. Only used as extra context.
    private static final Set<String> EXFIL_EVENT_TYPES = Set.of(
            "OUTBOUND_TRANSFER", "DATA_EXFILTRATION"
    );

    private final AlertRepository alertRepository;

    public RuleEngine(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    /** Detect and save. Used by the ingest pipeline. */
    public List<Alert> evaluate(List<SecurityEvent> events) {
        return alertRepository.saveAll(detect(events));
    }

    /** Replace all alerts for one run so replaying the same runId is idempotent. */
    @Transactional
    public List<Alert> replaceForRun(String runId, List<SecurityEvent> events) {
        alertRepository.deleteByRunId(runId);
        return alertRepository.saveAll(detect(events));
    }

    /** Detect only (no database). Public so the rules can be unit tested. */
    public List<Alert> detect(List<SecurityEvent> events) {

        List<Alert> alerts = new ArrayList<>();

        alerts.addAll(webScan(events));
        alerts.addAll(bruteForce(events));
        alerts.addAll(adminGroupChange(events));
        alerts.addAll(lateralMovement(events));
        alerts.addAll(suspiciousProcess(events));
        alerts.addAll(bulkDbRead(events));
        alerts.addAll(exfiltration(events));

        return alerts;
    }

    // Rule 1: Brute force + login after brute force
    // MITRE T1110 / T1078

    private List<Alert> bruteForce(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        Map<GroupKey, List<SecurityEvent>> successByKey = events.stream()
                .filter(e -> "LOGIN_SUCCESS".equals(e.getEventType())
                        && e.getSrcIp() != null
                        && e.getTimestamp() != null)
                .collect(Collectors.groupingBy(this::groupKey));

        Map<GroupKey, List<SecurityEvent>> failedByKey = events.stream()
                .filter(e -> "LOGIN_FAILED".equals(e.getEventType())
                        && e.getSrcIp() != null
                        && e.getTimestamp() != null)
                .collect(Collectors.groupingBy(this::groupKey));

        // Each success login raises at most one alert, even if several bursts precede it.
        Set<SecurityEvent> alreadyReported =
                java.util.Collections.newSetFromMap(new IdentityHashMap<>());

        for (Map.Entry<GroupKey, List<SecurityEvent>> entry : failedByKey.entrySet()) {

            for (List<SecurityEvent> burst : bursts(entry.getValue())) {

                if (!hasDenseWindow(burst, BRUTE_FORCE_THRESHOLD)) {
                    continue;
                }

                SecurityEvent first = burst.get(0);
                SecurityEvent last = burst.get(burst.size() - 1);
                String username = findMostTargetedUser(burst);

                out.add(createAlert(
                        "Brute Force Attack Detected",
                        burst.size() + " failed logins"
                                + (username != null ? " for " + username : "")
                                + " from " + last.getSrcIp()
                                + " over " + minutes(first, last) + ".",
                        "BRUTE_FORCE", "HIGH", "T1110", "CREDENTIAL_ACCESS",
                        last.getSrcIp(), username, last
                ));

                List<SecurityEvent> successes = new ArrayList<>(
                        successByKey.getOrDefault(entry.getKey(), List.of()));
                successes.sort(Comparator.comparing(SecurityEvent::getTimestamp));

                for (SecurityEvent success : successes) {

                    if (alreadyReported.contains(success)) {
                        continue;
                    }

                    Duration gap = Duration.between(
                            last.getTimestamp(), success.getTimestamp());

                    boolean sameUser = username == null
                            || success.getUser() == null
                            || username.equals(success.getUser());

                    if (!gap.isNegative()
                            && gap.compareTo(SUCCESS_AFTER) <= 0
                            && sameUser) {

                        alreadyReported.add(success);

                        out.add(createAlert(
                                "Login Succeeded After Brute Force",
                                "User " + success.getUser()
                                        + " logged in from " + success.getSrcIp()
                                        + " " + minutes(last, success)
                                        + " after " + burst.size() + " failed attempts.",
                                "LOGIN_AFTER_BRUTE_FORCE", "CRITICAL", "T1078",
                                "INITIAL_ACCESS",
                                success.getSrcIp(), success.getUser(), success
                        ));
                        break;
                    }
                }
            }
        }

        return out;
    }

    // Rule 2: Web scan (many 404s from one IP)
    // MITRE T1595

    private List<Alert> webScan(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        Map<GroupKey, List<SecurityEvent>> groups = events.stream()
                .filter(e -> "WEB_REQUEST".equals(e.getEventType())
                        && e.getSrcIp() != null
                        && e.getStatusCode() != null
                        && e.getStatusCode() == 404
                        && e.getTimestamp() != null)
                .collect(Collectors.groupingBy(this::groupKey));

        for (List<SecurityEvent> group : groups.values()) {

            for (List<SecurityEvent> burst : bursts(group)) {

                if (!hasDenseWindow(burst, WEB_SCAN_THRESHOLD)) {
                    continue;
                }

                SecurityEvent first = burst.get(0);
                SecurityEvent last = burst.get(burst.size() - 1);

                out.add(createAlert(
                        "Web Scan Detected",
                        burst.size() + " HTTP 404 requests from " + last.getSrcIp()
                                + " over " + minutes(first, last)
                                + ". This may indicate directory scanning.",
                        "WEB_SCAN", "MEDIUM", "T1595", "RECONNAISSANCE",
                        last.getSrcIp(), null, last
                ));
            }
        }

        return out;
    }

    // Rule 3: Admin group change (cloud IAM)
    // MITRE T1098

    private List<Alert> adminGroupChange(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        for (SecurityEvent event : events) {

            if (event.getTimestamp() == null || !isAdminGroupChange(event)) {
                continue;
            }

            out.add(createAlert(
                    "Administrative Group Change Detected",
                    "User " + event.getUser() + " ran " + event.getEventType()
                            + " on " + event.getResource()
                            + ". This may indicate privilege escalation.",
                    "ADMIN_GROUP_CHANGE", "HIGH", "T1098", "PRIVILEGE_ESCALATION",
                    event.getSrcIp(), event.getUser(), event
            ));
        }

        return out;
    }

    // CloudLogParser stores the raw ACTION as eventType (e.g. AddUserToGroup),
    // so match the real action plus an admin-looking target group.
    private boolean isAdminGroupChange(SecurityEvent e) {

        String type = e.getEventType();
        if (type == null) {
            return false;
        }
        if ("ADMIN_GROUP_CHANGE".equalsIgnoreCase(type)) {
            return true;
        }

        boolean groupAction = "AddUserToGroup".equalsIgnoreCase(type)
                || "AddMemberToGroup".equalsIgnoreCase(type)
                || "AttachUserPolicy".equalsIgnoreCase(type);

        String resource = e.getResource() == null ? "" : e.getResource().toLowerCase();
        boolean adminTarget = resource.contains("admin")
                || resource.contains("root")
                || resource.contains("owner");

        boolean succeeded = e.getOutcome() == null
                || "SUCCESS".equalsIgnoreCase(e.getOutcome());

        return groupAction && adminTarget && succeeded;
    }

    // Rule 4: Lateral movement (remote logins to 2+ hosts)
    // MITRE T1021

    private List<Alert> lateralMovement(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        Map<UserRunKey, List<SecurityEvent>> groups = events.stream()
                .filter(e -> "REMOTE_LOGIN".equals(e.getEventType())
                        && e.getUser() != null && !e.getUser().isBlank()
                        && e.getHost() != null && !e.getHost().isBlank()
                        && e.getTimestamp() != null)
                .collect(Collectors.groupingBy(e ->
                        new UserRunKey(e.getRunId(), e.getUser())));

        for (List<SecurityEvent> group : groups.values()) {

            List<SecurityEvent> sorted = new ArrayList<>(group);
            sorted.sort(Comparator.comparing(SecurityEvent::getTimestamp));

            int start = 0;

            while (start < sorted.size()) {

                // Take EVERY event within 6h of the window start, then count hosts.
                int end = start;
                while (end + 1 < sorted.size()
                        && Duration.between(sorted.get(start).getTimestamp(),
                                sorted.get(end + 1).getTimestamp())
                        .compareTo(LATERAL_WINDOW) <= 0) {
                    end++;
                }

                List<SecurityEvent> window = sorted.subList(start, end + 1);

                List<String> hosts = window.stream()
                        .map(SecurityEvent::getHost)
                        .distinct()
                        .toList();

                if (hosts.size() >= 2) {

                    SecurityEvent last = window.get(window.size() - 1);

                    Alert lateral = createAlert(
                            "Lateral Movement Detected",
                            "User " + last.getUser() + " logged in remotely to "
                                    + hosts.size() + " different hosts " + hosts
                                    + " within " + minutes(window.get(0), last) + ".",
                            "LATERAL_MOVEMENT", "HIGH", "T1021", "LATERAL_MOVEMENT",
                            last.getSrcIp(), last.getUser(), last
                    );
                    lateral.setHosts(String.join(",", hosts));
                    out.add(lateral);

                    start = end + 1;   // continue after this window
                } else {
                    start++;
                }
            }
        }

        return out;
    }

    // Rule 5: Suspicious process (credential dumping tools)
    // MITRE T1003

    private List<Alert> suspiciousProcess(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        for (SecurityEvent event : events) {

            if (!"PROCESS_START".equals(event.getEventType())
                    || event.getProcess() == null
                    || event.getTimestamp() == null) {
                continue;
            }

            if (SUSPICIOUS_PROCESSES.contains(baseName(event.getProcess()))) {

                out.add(createAlert(
                        "Suspicious Process Execution Detected",
                        "Process " + event.getProcess()
                                + " was executed by user " + event.getUser()
                                + (event.getHost() != null ? " on host " + event.getHost() : "")
                                + ". This process may be associated with credential dumping.",
                        "SUSPICIOUS_PROCESS", "HIGH", "T1003", "CREDENTIAL_ACCESS",
                        event.getSrcIp(), event.getUser(), event
                ));
            }
        }

        return out;
    }

    // Rule 6: Bulk database read
    // MITRE T1213

    private List<Alert> bulkDbRead(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        for (SecurityEvent event : events) {

            if ("DATABASE_QUERY".equals(event.getEventType())
                    && event.getRowsCount() != null
                    && event.getRowsCount() >= BULK_ROWS_THRESHOLD) {

                out.add(createAlert(
                        "Bulk Database Read Detected",
                        event.getRowsCount() + " rows read in one query by "
                                + event.getUser()
                                + (event.getHost() != null ? " on " + event.getHost() : "")
                                + ". This activity may indicate bulk data collection.",
                        "BULK_DB_READ", "CRITICAL", "T1213", "COLLECTION",
                        event.getSrcIp(), event.getUser(), event
                ));
            }
        }

        return out;
    }

    // Rule 7: Exfiltration (outbound transfer from a host)
    // MITRE T1048 - Exfiltration Over Alternative Protocol

    private List<Alert> exfiltration(List<SecurityEvent> events) {

        List<Alert> out = new ArrayList<>();

        for (SecurityEvent event : events) {

            if (event.getTimestamp() == null
                    || event.getEventType() == null
                    || !EXFIL_EVENT_TYPES.contains(event.getEventType())) {
                continue;
            }

            out.add(createAlert(
                    "Data Exfiltration Detected",
                    "User " + event.getUser() + " started an outbound transfer"
                            + (event.getProcess() != null ? " using " + event.getProcess() : "")
                            + (event.getHost() != null ? " on host " + event.getHost() : "")
                            + ". Data may be leaving the network.",
                    "DATA_EXFILTRATION", "CRITICAL", "T1048", "EXFILTRATION",
                    event.getSrcIp(), event.getUser(), event
            ));
        }

        return out;
    }

    // ---------- helpers ----------

    // Split a group into bursts: a new burst starts when the gap to the
    // previous event is larger than BURST_GAP.
    private List<List<SecurityEvent>> bursts(List<SecurityEvent> group) {

        List<SecurityEvent> sorted = new ArrayList<>(group);
        sorted.sort(Comparator.comparing(SecurityEvent::getTimestamp));

        List<List<SecurityEvent>> result = new ArrayList<>();
        List<SecurityEvent> current = new ArrayList<>();

        for (SecurityEvent e : sorted) {
            if (!current.isEmpty()) {
                Duration gap = Duration.between(
                        current.get(current.size() - 1).getTimestamp(),
                        e.getTimestamp());
                if (gap.compareTo(BURST_GAP) > 0) {
                    result.add(current);
                    current = new ArrayList<>();
                }
            }
            current.add(e);
        }

        if (!current.isEmpty()) {
            result.add(current);
        }

        return result;
    }

    // True if at least `threshold` events fall inside one WINDOW.
    private boolean hasDenseWindow(List<SecurityEvent> sorted, int threshold) {

        int start = 0;

        for (int end = 0; end < sorted.size(); end++) {

            while (Duration.between(
                    sorted.get(start).getTimestamp(),
                    sorted.get(end).getTimestamp()).compareTo(WINDOW) > 0) {
                start++;
            }

            if (end - start + 1 >= threshold) {
                return true;
            }
        }

        return false;
    }

    // "C:\Tools/x\mimikatz.exe" -> "mimikatz.exe"
    private String baseName(String path) {

        String normalized = path.replace('\\', '/');
        return normalized.substring(normalized.lastIndexOf('/') + 1)
                .toLowerCase()
                .trim();
    }

    private String minutes(SecurityEvent from, SecurityEvent to) {

        long secs = Math.max(0,
                Duration.between(from.getTimestamp(), to.getTimestamp()).getSeconds());

        if (secs < 90) {
            return secs + " seconds";
        }
        if (secs < 5400) {
            return Math.round(secs / 60.0) + " minutes";
        }
        return String.format("%.1f hours", secs / 3600.0);
    }

    private String findMostTargetedUser(List<SecurityEvent> events) {

        Map<String, Long> counts = events.stream()
                .map(SecurityEvent::getUser)
                .filter(Objects::nonNull)
                .collect(Collectors.groupingBy(u -> u, Collectors.counting()));

        return counts.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse(null);
    }

    private GroupKey groupKey(SecurityEvent event) {
        return new GroupKey(event.getRunId(), event.getSrcIp());
    }

    private record GroupKey(String runId, String sourceIp) {}

    private record UserRunKey(String runId, String username) {}

    private Alert createAlert(
            String title, String description, String ruleName,
            String severity, String mitre, String stage,
            String sourceIp, String username, SecurityEvent event) {

        Alert alert = new Alert();

        alert.setTitle(title);
        alert.setDescription(description.length() > MAX_DESCRIPTION
                ? description.substring(0, MAX_DESCRIPTION) : description);
        alert.setRuleName(ruleName);
        alert.setSeverity(severity);
        alert.setMitreTag(mitre);
        alert.setStage(stage);
        alert.setSourceIp(sourceIp);
        alert.setUsername(username);
        alert.setHost(event.getHost());
        alert.setEventTime(event.getTimestamp());
        alert.setRunId(event.getRunId());

        return alert;
    }
}
