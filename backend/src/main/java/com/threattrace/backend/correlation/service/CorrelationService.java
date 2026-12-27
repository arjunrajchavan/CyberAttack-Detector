package com.threattrace.backend.correlation.service;

import com.threattrace.backend.correlation.entity.Incident;
import com.threattrace.backend.correlation.entity.IncidentAlert;
import com.threattrace.backend.correlation.repository.IncidentAlertRepository;
import com.threattrace.backend.correlation.repository.IncidentRepository;
import com.threattrace.backend.detection.entity.Alert;
import com.threattrace.backend.ml.AnomalyResult;
import com.threattrace.backend.response.entity.IncidentAction;
import com.threattrace.backend.response.repository.IncidentActionRepository;
import com.threattrace.backend.response.service.ActionRecommender;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Groups alerts into incidents (attack chains) and scores them.
 *
 * Two alerts are linked when they share a username or a source IP AND are at most
 * LINK_WINDOW apart in event time (chained, so a long attack stays one incident).
 * Linking uses Union-Find, so A-B and B-C make A, B, C one incident.
 *
 * risk = severity x anomaly factor x asset criticality x stage multiplier, scaled to 0-100
 *   severity          highest alert severity (CRITICAL 1.0, HIGH 0.75, MEDIUM 0.5, LOW 0.3)
 *   anomaly factor    0.5 + 0.5 x anomaly score of the incident's entities (0 to 1, from ML or the fallback),
 *                     so a rule hit is never discounted below half
 *   asset criticality most critical host touched (db, dc, fs = 1.0; app = 0.8; others 0.6)
 *   stage multiplier  1.0 + 0.1 per distinct kill-chain stage
 */
@Service
public class CorrelationService {

    private static final Duration LINK_WINDOW = Duration.ofHours(6);

    private final double neutralAnomaly;
    private final double entityOverlapWeight;
    private final double temporalProximityWeight;
    private final double stageCoherenceWeight;

    // Kill-chain order, used for sorting stages and for the stage count.
    public static final List<String> STAGE_ORDER = List.of(
            "RECONNAISSANCE",
            "CREDENTIAL_ACCESS",
            "INITIAL_ACCESS",
            "PRIVILEGE_ESCALATION",
            "LATERAL_MOVEMENT",
            "DISCOVERY",
            "COLLECTION",
            "EXFILTRATION"
    );

    private final IncidentRepository incidentRepository;
    private final IncidentAlertRepository incidentAlertRepository;
    private final IncidentActionRepository incidentActionRepository;
    private final ActionRecommender actionRecommender;

    public CorrelationService(IncidentRepository incidentRepository,
                              IncidentAlertRepository incidentAlertRepository,
                              IncidentActionRepository incidentActionRepository,
                              ActionRecommender actionRecommender,
                              @Value("${threattrace.correlation.neutral-anomaly:0.7}") double neutralAnomaly,
                              @Value("${threattrace.correlation.confidence.entity-overlap-weight:0.45}") double entityOverlapWeight,
                              @Value("${threattrace.correlation.confidence.temporal-proximity-weight:0.30}") double temporalProximityWeight,
                              @Value("${threattrace.correlation.confidence.stage-coherence-weight:0.25}") double stageCoherenceWeight) {
        this.incidentRepository = incidentRepository;
        this.incidentAlertRepository = incidentAlertRepository;
        this.incidentActionRepository = incidentActionRepository;
        this.actionRecommender = actionRecommender;
        this.neutralAnomaly = neutralAnomaly;
        this.entityOverlapWeight = entityOverlapWeight;
        this.temporalProximityWeight = temporalProximityWeight;
        this.stageCoherenceWeight = stageCoherenceWeight;
    }

    /** An incident before it is saved: the incident, its alerts and its recommended steps. */
    public record Draft(Incident incident, List<Alert> alerts, List<ActionRecommender.Recommendation> actions) {}

    public record ScoreBreakdown(double severityWeight,
                                 double anomalyScore,
                                 double anomalyFactor,
                                 double assetCriticality,
                                 double stageMultiplier,
                                 int riskScore,
                                 String anomalySource,
                                 List<String> anomalyReasons) {}

    // ---------- main entry ----------

    public List<Incident> correlate(String runId, List<Alert> alerts) {
        return correlate(runId, alerts, AnomalyResult.none());
    }

    /**
     * Correlate the alerts of ONE run. Safe to call twice for the same runId:
     * the earlier incidents of that run are replaced.
     */
    @Transactional
    public List<Incident> correlate(String runId, List<Alert> alerts, AnomalyResult anomaly) {

        incidentActionRepository.deleteByRunId(runId);
        incidentAlertRepository.deleteByRunId(runId);
        incidentRepository.deleteByRunId(runId);

        List<Incident> saved = new ArrayList<>();

        for (Draft draft : plan(runId, alerts, anomaly)) {

            Incident incident = incidentRepository.save(draft.incident());

            List<IncidentAlert> links = new ArrayList<>();
            for (Alert alert : draft.alerts()) {
                links.add(new IncidentAlert(incident.getId(), alert.getId(), runId));
            }
            incidentAlertRepository.saveAll(links);

            List<IncidentAction> actions = new ArrayList<>();
            int position = 0;
            for (ActionRecommender.Recommendation r : draft.actions()) {
                actions.add(new IncidentAction(incident.getId(), runId, position++, r.text(), r.severity()));
            }
            incidentActionRepository.saveAll(actions);

            saved.add(incident);
        }

        saved.sort(Comparator.comparingInt(Incident::getRiskScore).reversed());
        return saved;
    }

    /** Pure part (no database): alerts in, incident drafts out. */
    public List<Draft> plan(String runId, List<Alert> alerts, AnomalyResult anomaly) {

        List<Draft> drafts = new ArrayList<>();

        for (List<Alert> cluster : cluster(alerts)) {
            drafts.add(buildDraft(runId, cluster, anomaly));
        }

        return drafts;
    }

    // ---------- clustering ----------

    /** Groups alerts into clusters. Each cluster is sorted by event time. Alerts with no id or time are ignored. */
    public List<List<Alert>> cluster(List<Alert> alerts) {

        List<Alert> usable = alerts.stream()
                .filter(a -> a.getId() != null && a.getEventTime() != null)
                .sorted(Comparator.comparing(Alert::getEventTime))
                .toList();

        if (usable.isEmpty()) {
            return List.of();
        }

        int[] parent = new int[usable.size()];
        for (int i = 0; i < parent.length; i++) {
            parent[i] = i;
        }

        link(usable, parent, "user:", Alert::getUsername);
        link(usable, parent, "ip:", Alert::getSourceIp);

        Map<Integer, List<Alert>> clusters = new LinkedHashMap<>();
        for (int i = 0; i < usable.size(); i++) {
            clusters.computeIfAbsent(find(parent, i), k -> new ArrayList<>()).add(usable.get(i));
        }

        return new ArrayList<>(clusters.values());
    }

    private void link(List<Alert> sortedAlerts, int[] parent, String prefix,
                      Function<Alert, String> keyFn) {

        Map<String, Integer> lastIndexForKey = new LinkedHashMap<>();

        for (int i = 0; i < sortedAlerts.size(); i++) {

            String key = keyFn.apply(sortedAlerts.get(i));
            if (key == null || key.isBlank()) {
                continue;
            }
            key = prefix + key;

            Integer previous = lastIndexForKey.get(key);

            if (previous != null) {
                Duration gap = Duration.between(
                        sortedAlerts.get(previous).getEventTime(),
                        sortedAlerts.get(i).getEventTime());

                if (gap.compareTo(LINK_WINDOW) <= 0) {
                    union(parent, previous, i);
                }
            }

            lastIndexForKey.put(key, i);
        }
    }

    private int find(int[] parent, int x) {
        while (parent[x] != x) {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        return x;
    }

    private void union(int[] parent, int a, int b) {
        int ra = find(parent, a);
        int rb = find(parent, b);
        if (ra != rb) {
            parent[rb] = ra;
        }
    }

    // ---------- incident + risk ----------

    public Draft buildDraft(String runId, List<Alert> cluster, AnomalyResult anomaly) {

        List<String> stages = stagesOf(cluster);

        String user = mostCommon(cluster.stream().map(Alert::getUsername).toList());
        String ip = mostCommon(cluster.stream().map(Alert::getSourceIp).toList());

        // Entities of this incident, as the ML side names them (usernames and IPs)
        Set<String> entities = new LinkedHashSet<>();
        for (Alert a : cluster) {
            if (a.getUsername() != null) entities.add(a.getUsername());
            if (a.getSourceIp() != null) entities.add(a.getSourceIp());
        }

        Double anomalyScore = anomaly.bestScore(entities);
        List<String> reasons = anomaly.reasonsFor(entities);

        ScoreBreakdown breakdown = breakdown(cluster, stages.size(), anomalyScore, anomaly.source(), reasons);
        int risk = breakdown.riskScore();

        Incident incident = new Incident();
        incident.setRunId(runId);
        incident.setRiskScore(risk);
        incident.setSeverity(bucket(risk));
        incident.setStatus("OPEN");
        incident.setPrimaryUser(user);
        incident.setPrimaryIp(ip);
        incident.setFirstSeen(cluster.get(0).getEventTime());
        incident.setLastSeen(cluster.get(cluster.size() - 1).getEventTime());
        incident.setAlertCount(cluster.size());
        incident.setStageCount(stages.size());
        incident.setStages(String.join(",", stages));
        incident.setTitle(title(cluster, stages, user, ip));
        incident.setAnomalyScore(anomalyScore);
        incident.setAnomalySource(anomalyScore == null ? "NONE" : anomaly.source());
        incident.setAnomalyReasons(truncate(String.join(" | ", reasons), 1000));
        incident.setCorrelationConfidence(computeCorrelationConfidence(cluster, user, ip, stages.size()));

        return new Draft(incident, cluster, actionRecommender.recommend(cluster));
    }

    /**
     * Deterministic 0-100 confidence score for grouping a cluster of alerts into one incident.
     * Single-alert clusters have no cross-alert link evidence, so they receive a neutral 50.0.
     * Multi-alert clusters combine shared-entity overlap (45%), temporal proximity inside
     * LINK_WINDOW (30%), and kill-chain stage coherence (25%).
     */
    public double computeCorrelationConfidence(List<Alert> cluster,
                                               String primaryUser,
                                               String primaryIp,
                                               int stageCount) {
        if (cluster == null || cluster.isEmpty()) {
            return 0.0;
        }
        if (cluster.size() == 1) {
            return 50.0;
        }

        // 1. Entity overlap: how consistently alerts share the primary user and/or primary IP.
        double overlapSum = 0.0;
        for (Alert a : cluster) {
            boolean matchesUser = primaryUser != null && primaryUser.equals(a.getUsername());
            boolean matchesIp = primaryIp != null && primaryIp.equals(a.getSourceIp());
            if (matchesUser && matchesIp) {
                overlapSum += 1.0;
            } else if (matchesUser || matchesIp) {
                overlapSum += 0.7;
            }
        }
        double entityOverlap = overlapSum / cluster.size();

        // 2. Temporal tightness: average gap between consecutive sorted alerts relative to LINK_WINDOW.
        List<Alert> timed = cluster.stream()
                .filter(a -> a.getEventTime() != null)
                .sorted(Comparator.comparing(Alert::getEventTime))
                .toList();
        double temporalProximity = 0.5;
        if (timed.size() >= 2) {
            long windowMillis = Math.max(1L, LINK_WINDOW.toMillis());
            double gapRatioSum = 0.0;
            for (int i = 1; i < timed.size(); i++) {
                long gapMs = Math.max(0L, Duration.between(
                        timed.get(i - 1).getEventTime(),
                        timed.get(i).getEventTime()).toMillis());
                double gapRatio = Math.min(1.0, (double) gapMs / windowMillis);
                gapRatioSum += (1.0 - gapRatio);
            }
            temporalProximity = gapRatioSum / (timed.size() - 1);
        }

        // 3. Stage coherence: distinct stages up to 4+ indicate a structured multi-stage chain.
        double stageScore = Math.min(1.0, stageCount / 4.0);

        double raw = (entityOverlapWeight * entityOverlap + temporalProximityWeight * temporalProximity + stageCoherenceWeight * stageScore) * 100.0;
        return Math.round(Math.max(0.0, Math.min(100.0, raw)) * 10.0) / 10.0;
    }

    /** anomalyScore may be null (not scored): the neutral value is used. */
    public ScoreBreakdown breakdown(List<Alert> cluster, int stageCount,
                                    Double anomalyScore, String source, List<String> reasons) {

        double severity = cluster.stream()
                .mapToDouble(a -> severityWeight(a.getSeverity()))
                .max().orElse(0.3);

        double rawAnomaly = anomalyScore == null ? neutralAnomaly : anomalyScore;
        double factor = 0.5 + 0.5 * rawAnomaly;

        double asset = cluster.stream()
                .map(Alert::getHost)
                .filter(Objects::nonNull)
                .mapToDouble(CorrelationService::assetCriticality)
                .max().orElse(0.7);

        double severityOut = round2(severity);
        double rawAnomalyOut = round2(rawAnomaly);
        double factorOut = round2(factor);
        double assetOut = round2(asset);
        double stageOut = round2(1.0 + 0.1 * stageCount);
        int riskOut = (int) Math.round(Math.min(1.0,
                severityOut * factorOut * assetOut * stageOut) * 100);

        return new ScoreBreakdown(
                severityOut,
                rawAnomalyOut,
                factorOut,
                assetOut,
                stageOut,
                riskOut,
                anomalyScore == null ? "NONE" : source,
                reasons == null ? List.of() : reasons);
    }

    public static List<String> stagesOf(List<Alert> cluster) {
        return cluster.stream()
                .map(Alert::getStage)
                .filter(Objects::nonNull)
                .collect(Collectors.toCollection(TreeSet::new))
                .stream()
                .sorted(Comparator.comparingInt(CorrelationService::stageRank))
                .toList();
    }

    public static double severityWeight(String severity) {
        if (severity == null) {
            return 0.3;
        }
        return switch (severity.toUpperCase()) {
            case "CRITICAL" -> 1.0;
            case "HIGH" -> 0.75;
            case "MEDIUM" -> 0.5;
            default -> 0.3;
        };
    }

    public static double assetCriticality(String host) {
        String h = host.toLowerCase();
        if (h.startsWith("db") || h.startsWith("dc") || h.startsWith("fs")) {
            return 1.0;
        }
        if (h.startsWith("app")) {
            return 0.8;
        }
        return 0.6;
    }

    public static String bucket(int risk) {
        if (risk >= 85) return "CRITICAL";
        if (risk >= 65) return "HIGH";
        if (risk >= 40) return "MEDIUM";
        return "LOW";
    }

    private static int stageRank(String stage) {
        int i = STAGE_ORDER.indexOf(stage);
        return i < 0 ? STAGE_ORDER.size() : i;
    }

    private static double round2(double v) {
        return Math.round(v * 100) / 100.0;
    }

    private static String truncate(String s, int max) {
        return s.length() > max ? s.substring(0, max) : s;
    }

    private String title(List<Alert> cluster, List<String> stages, String user, String ip) {

        String who = user != null ? user : (ip != null ? ip : "unknown entity");

        if (stages.size() >= 3) {
            return "Multi-stage attack on " + who + " (" + stages.size() + " stages)";
        }

        if (cluster.size() == 1) {
            return cluster.get(0).getTitle() + " - " + who;
        }

        return "Suspicious activity on " + who + " (" + cluster.size() + " alerts)";
    }

    private static String mostCommon(List<String> values) {
        return values.stream()
                .filter(Objects::nonNull)
                .collect(Collectors.groupingBy(v -> v, Collectors.counting()))
                .entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(Map.Entry::getKey)
                .orElse(null);
    }
}
