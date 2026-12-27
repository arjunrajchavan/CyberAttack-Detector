// Pure aggregation for the Overview page. Works on whatever the API layer returns (mock or real);
// it never reads mock tables, so real data can never be mixed with demo data by accident.
import { clamp, percentOf, toFiniteNumber } from './math.js';
import { sevKey, toEpoch } from './format.js';

const OVERVIEW_SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
const SEVERITY_RANK = new Map(OVERVIEW_SEVERITIES.map((severity, index) => [severity.toLowerCase(), OVERVIEW_SEVERITIES.length - index]));
const rankOf = (severity) => SEVERITY_RANK.get(sevKey(severity)) ?? 0;

const alertTime = (alert) => toEpoch(alert.eventTime ?? alert.timestamp) || toEpoch(alert.time, String(alert.timestamp ?? '').slice(0, 10));

export function sortOverviewAlerts(alerts = []) {
  return [...alerts].sort((left, right) => (
    rankOf(right.severity) - rankOf(left.severity)
    || alertTime(right) - alertTime(left)
    || String(left.id ?? '').localeCompare(String(right.id ?? ''))
  ));
}

export function sortOverviewAlertsByEventTime(alerts = []) {
  return [...alerts].sort((left, right) => (
    alertTime(left) - alertTime(right) || String(left.id ?? '').localeCompare(String(right.id ?? ''))
  ));
}

/** Highest-risk incident of a run (first one wins on ties). */
export function pickPrimaryIncident(incidents = []) {
  return incidents.reduce((best, item) => {
    const score = toFiniteNumber(item.riskScore, Number.NEGATIVE_INFINITY);
    const bestScore = best ? toFiniteNumber(best.riskScore, Number.NEGATIVE_INFINITY) : Number.NEGATIVE_INFINITY;
    return !best || score > bestScore ? item : best;
  }, null);
}

const byRiskDesc = (left, right) => (
  (right.riskScore ?? Number.NEGATIVE_INFINITY) - (left.riskScore ?? Number.NEGATIVE_INFINITY)
  || String(left.name ?? '').localeCompare(String(right.name ?? ''))
);

export function selectOverviewSections({ alerts = [], entities = [], stats = {} } = {}) {
  const source = Array.isArray(stats.topRisky) ? stats.topRisky : entities;
  const ranked = source.map((entity, index) => ({
    ...entity,
    id: entity.id ?? `${entity.type ?? 'entity'}:${entity.name ?? index}`,
    riskScore: toFiniteNumber(entity.riskScore ?? entity.score),
  }));
  const typeOf = (entity) => String(entity.type ?? '').toLowerCase();
  const topRiskyUsers = ranked.filter((entity) => typeOf(entity).includes('user') || typeOf(entity).includes('account')).sort(byRiskDesc);
  const topRiskyHosts = ranked.filter((entity) => typeOf(entity).includes('host') || typeOf(entity).includes('ip')).sort(byRiskDesc);

  const severityCounts = Object.fromEntries(OVERVIEW_SEVERITIES.map((severity) => [severity, 0]));
  alerts.forEach((alert) => {
    const severity = OVERVIEW_SEVERITIES.find((value) => value.toLowerCase() === sevKey(alert.severity));
    if (severity) severityCounts[severity] += 1;
  });

  const alertsByRule = Array.isArray(stats.alertsByRule)
    ? stats.alertsByRule.map((rule) => ({
      ruleId: rule.ruleId ?? null,
      ruleName: rule.ruleName || 'Rule name unavailable',
      count: toFiniteNumber(rule.count, 0),
    }))
    : [...alerts.reduce((counts, alert) => {
      const ruleId = alert.ruleId ?? null;
      const ruleName = alert.ruleName || 'Rule name unavailable';
      const key = ruleId || ruleName;
      const current = counts.get(key) || { ruleId, ruleName, count: 0 };
      current.count += 1;
      counts.set(key, current);
      return counts;
    }, new Map()).values()];
  alertsByRule.sort((left, right) => right.count - left.count || left.ruleName.localeCompare(right.ruleName));

  return {
    priorityAlerts: sortOverviewAlerts(alerts),
    replayAlerts: sortOverviewAlertsByEventTime(alerts),
    topRiskyUsers,
    topRiskyHosts,
    severityCounts,
    alertsByRule,
  };
}

export function selectOverviewMetrics({ run, stats = {}, alerts = [], incidents = [] }) {
  const riskScores = incidents.map((incident) => toFiniteNumber(incident.riskScore)).filter((score) => score !== null);
  const isActive = (incident) => {
    const status = sevKey(incident.status).replace(/[\s-]+/g, '_');
    return status !== 'resolved' && status !== 'false_positive' && status !== 'closed';
  };
  const pick = (statValue, fallback) => (Number.isFinite(statValue) ? statValue : fallback);

  return {
    eventsIngested: pick(stats.events, run?.eventsIngested ?? null),
    openAlerts: alerts.filter((alert) => sevKey(alert.status) !== 'resolved').length,
    alertCount: pick(stats.alerts, alerts.length),
    activeIncidents: pick(stats.activeIncidents, incidents.filter(isActive).length),
    incidentCount: pick(stats.incidents, incidents.length),
    criticalIncidents: pick(stats.criticalIncidents, incidents.filter((incident) => sevKey(incident.severity) === 'critical').length),
    highestRisk: pick(stats.highestRisk, riskScores.length ? Math.max(...riskScores) : null),
    correlatedEvents: pick(stats.correlatedEvents, run?.correlatedEvents ?? null),
  };
}

/** Share of the run's events that ended up correlated, as a 0-100 percentage. */
export const correlationRate = (metrics) => percentOf(metrics.correlatedEvents, metrics.eventsIngested);

export function buildOverview({ run, stats = {}, alerts = [], incidents = [], entities = [], stages = [] }) {
  if (!run) throw new RangeError('buildOverview requires a run.');
  const primaryIncident = pickPrimaryIncident(incidents);
  const metrics = selectOverviewMetrics({ run, stats, alerts, incidents });
  const sections = selectOverviewSections({ alerts, entities: [...entities], stats });

  return {
    run,
    alerts,
    incidents,
    entities,
    stages,
    primaryIncident,
    ...sections,
    metrics,
    funnel: [
      { label: 'Events ingested', count: metrics.eventsIngested },
      { label: 'Normalized', count: run.normalizedEvents ?? null },
      { label: 'Correlated', count: metrics.correlatedEvents },
      { label: 'Alerts', count: metrics.alertCount },
      { label: 'Incidents', count: metrics.incidentCount },
    ],
  };
}

// ---------------------------------------------------------------------------------------------
// Response guidance for an alert. Unknown stages get generic guidance instead of throwing, so a
// new stage name coming from the real API can never blank the page.

const responseActionsByStage = {
  Exfiltration: [
    { title: 'Validate the destination and preserve transfer telemetry', priority: 'Review' },
    { title: 'Limit storage access while the incident is investigated', priority: 'Containment' },
    { title: 'Coordinate outbound controls with the incident lead', priority: 'Response' },
  ],
  'Privilege Escalation': [
    { title: 'Verify the membership change with the account owner', priority: 'Review' },
    { title: 'Revoke privilege changes that are not approved', priority: 'Containment' },
    { title: 'Audit account activity since the privilege update', priority: 'Investigation' },
  ],
  'Lateral Movement': [
    { title: 'Validate the source and destination hosts with the system owner', priority: 'Review' },
    { title: 'Restrict remote administration between affected hosts', priority: 'Containment' },
    { title: 'Preserve endpoint and authentication records', priority: 'Investigation' },
  ],
  'Initial Access': [
    { title: 'Confirm the sign-in with the account owner', priority: 'Review' },
    { title: 'Reset credentials if the activity is unauthorized', priority: 'Containment' },
    { title: 'Review active sessions and strengthen sign-in verification', priority: 'Investigation' },
  ],
  'Credential Access': [
    { title: 'Validate the account and device context', priority: 'Review' },
    { title: 'Rotate credentials if compromise is confirmed', priority: 'Containment' },
    { title: 'Review related sign-ins and session activity', priority: 'Investigation' },
  ],
  Discovery: [
    { title: 'Review the observed commands and accessed records', priority: 'Review' },
    { title: 'Limit access to the affected data while validating scope', priority: 'Containment' },
    { title: 'Preserve database and endpoint audit records', priority: 'Investigation' },
  ],
  Reconnaissance: [
    { title: 'Review the requests and source context', priority: 'Review' },
    { title: 'Apply existing edge controls if activity is confirmed malicious', priority: 'Containment' },
    { title: 'Correlate the source with other events in the run', priority: 'Investigation' },
  ],
};

const genericActions = [
  { title: 'Review the alert evidence and confirm the activity with the asset owner', priority: 'Review' },
  { title: 'Contain the affected account or host if the activity is not approved', priority: 'Containment' },
  { title: 'Preserve related logs and correlate with other events in the run', priority: 'Investigation' },
];

export function getAlertDetails(alert, incident) {
  const stageNames = Object.keys(responseActionsByStage);
  const stage = stageNames.find((name) => name.toLowerCase() === String(alert?.stage ?? '').trim().toLowerCase());
  const alertRiskValue = toFiniteNumber(alert?.risk);
  const confidenceValue = toFiniteNumber(incident?.correlationConfidence);
  const alertRisk = alertRiskValue === null ? null : clamp(alertRiskValue, 0, 100);
  const confidence = confidenceValue === null ? null : clamp(confidenceValue, 0, 100);
  const riskFactors = [];
  if (alertRisk !== null) riskFactors.push({ label: 'Alert risk score', value: alertRisk });
  if (confidence !== null) riskFactors.push({ label: 'Correlation confidence', value: confidence });

  return {
    evidence: [
      { label: 'Detection explanation', value: alert?.description || 'No detection explanation is available.' },
      { label: 'Linked incident', value: incident ? `${incident.id} · ${incident.title ?? 'Title unavailable'}` : 'Unavailable' },
      { label: 'Observed window', value: incident ? `${incident.firstSeen ?? 'Unavailable'} – ${incident.lastSeen ?? 'Unavailable'}` : 'Unavailable' },
    ],
    riskFactors,
    staticGuidance: stage ? responseActionsByStage[stage] : genericActions,
  };
}
