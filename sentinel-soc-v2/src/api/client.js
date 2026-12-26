// =================================================================================================
// Sentinel SOC API layer  —  the ONLY file you need to touch to connect a real backend.
//
//   1. Set the backend URL in `.env.local`:   VITE_API_BASE=http://localhost:8080/api/v1
//   2. Mock data is opt-in:                   VITE_USE_MOCK=true
//   3. (optional) auth / timeout / extras:    VITE_API_TOKEN, VITE_API_TIMEOUT_MS,
//                                             VITE_API_CREDENTIALS
//
// Every response goes through the adapters below (adaptRun, adaptAlert, ...). They accept the
// common alternative field names (runId/id, riskScore/risk/score, startedAt/firstSeen ...), fill
// safe defaults and throw a readable ApiError when something essential (an ID) is missing, so the
// UI components never see a shape they cannot render. If your backend uses different names, change
// ONLY the adapters or the ROUTES table here.
//
// Mixed mode: enable VITE_USE_MOCK=true and list real endpoint names in VITE_REAL_ENDPOINTS
// (runs,stats,alerts,incidents,incident,graph,events,patchIncident,approveAction) to move
// them to the real API one at a time.
// =================================================================================================
import {
  getIncidentDetail,
  getIncidentHistory,
  getLogExplorerEvents,
  getMockAlerts,
  getMockIncidents,
  getMockRuns,
  getMockStats,
} from '../data/mockData.js';
import { pickPrimaryIncident } from '../lib/overview.js';
import { buildSearchText, matchesQuery } from '../lib/search.js';
import { clockTime, sevKey, shortUtc, toEpoch } from '../lib/format.js';
import { computeRiskScore, pageCount, toFiniteNumber } from '../lib/math.js';

const ENV = import.meta.env ?? {};
const splitList = (value) => String(value || '').split(',').map((item) => item.trim()).filter(Boolean);

export const API_CONFIG = {
  baseUrl: String(ENV.VITE_API_BASE || 'http://localhost:8080/api/v1').replace(/\/+$/, ''),
  useMock: ENV.VITE_USE_MOCK === 'true',
  realEndpoints: new Set(splitList(ENV.VITE_REAL_ENDPOINTS)),
  token: String(ENV.VITE_API_TOKEN || ''),
  timeoutMs: toFiniteNumber(ENV.VITE_API_TIMEOUT_MS, 15000),
  credentials: ENV.VITE_API_CREDENTIALS || undefined,
  // Filters without backend data (severity, stage, incidentId) remain current-page-only.
  eventServerParams: new Set(['q', 'sourceType', 'from', 'to', 'sortOrder']),
};

const DEFAULT_PAGE_SIZE = 10;
const RETRY_STATUSES = new Set([502, 503, 504]);
const enc = encodeURIComponent;

const ROUTES = {
  runs: () => '/runs',
  riskSamples: (id) => `/runs/${enc(id)}/risk-samples`,
  stats: () => '/stats',
  alerts: () => '/alerts',
  incidents: () => '/incidents',
  incident: (id) => `/incidents/${enc(id)}`,
  graph: (id) => `/incidents/${enc(id)}/graph`,
  events: () => '/events',
  patchIncident: (id) => `/incidents/${enc(id)}`,
  approveAction: (id, actionId) => `/incidents/${enc(id)}/actions/${enc(actionId)}/approve`,
};
const ENDPOINT_NAMES = Object.keys(ROUTES);

export class ApiError extends Error {
  constructor(message, { endpoint = null, status = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.endpoint = endpoint;
    this.status = status;
  }
}

// ------------------------------------------------------------------------------------------------
// Transport
// ------------------------------------------------------------------------------------------------

function assertValue(value, label) {
  if (typeof value !== 'string' || value.trim() === '') throw new ApiError(`${label} is required.`);
  return value.trim();
}

const shouldUseMock = (endpoint) => (API_CONFIG.realEndpoints.has(endpoint) ? false : API_CONFIG.useMock);

function getErrorMessage(payload, fallback) {
  if (typeof payload?.message === 'string' && payload.message.trim()) return payload.message;
  if (typeof payload?.error === 'string' && payload.error.trim()) return payload.error;
  if (typeof payload === 'string' && payload.trim()) return payload.slice(0, 300);
  return fallback;
}

async function request(endpoint, path, { method = 'GET', query = {}, body } = {}) {
  let url;
  try {
    url = new URL(`${API_CONFIG.baseUrl}${path}`);
  } catch (error) {
    throw new ApiError(`Invalid VITE_API_BASE configuration: ${error instanceof Error ? error.message : String(error)}`, { endpoint });
  }
  Object.entries(query).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
  });

  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (API_CONFIG.token) headers.Authorization = `Bearer ${API_CONFIG.token}`;

  const attempts = method === 'GET' ? 2 : 1;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), API_CONFIG.timeoutMs);
    let response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: API_CONFIG.credentials,
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timer);
      if (attempt < attempts) continue;
      const reason = controller.signal.aborted
        ? `request timed out after ${API_CONFIG.timeoutMs} ms`
        : (error instanceof Error ? error.message : String(error));
      throw new ApiError(`Unable to reach ${url.origin}: ${reason}`, { endpoint });
    }
    if (RETRY_STATUSES.has(response.status) && attempt < attempts) {
      clearTimeout(timer);
      continue;
    }

    let text = '';
    try {
      text = await response.text();
    } finally {
      clearTimeout(timer);
    }
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        if (response.ok) throw new ApiError(`Invalid JSON response from ${endpoint}.`, { endpoint, status: response.status });
        payload = text;
      }
    }
    if (!response.ok) {
      throw new ApiError(getErrorMessage(payload, response.statusText || `Request failed with status ${response.status}.`), {
        endpoint,
        status: response.status,
      });
    }
    return payload;
  }
  throw new ApiError(`Request to ${endpoint} failed.`, { endpoint });
}

// ------------------------------------------------------------------------------------------------
// Adapters  (backend JSON -> the shapes the UI renders)
// ------------------------------------------------------------------------------------------------

const pick = (object, ...keys) => {
  for (const key of keys) {
    if (object?.[key] !== undefined && object[key] !== null) return object[key];
  }
  return undefined;
};
const asArray = (value) => (Array.isArray(value) ? value : []);
const isIso = (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(value);
const requireId = (record, keys, label, endpoint) => {
  const id = pick(record, ...keys);
  if (id === undefined || String(id).trim() === '') throw new ApiError(`Invalid ${label} record: missing ID.`, { endpoint });
  return String(id);
};

const ENVELOPE_KEYS = new Set(['data', 'success', 'status', 'message', 'error', 'timestamp', 'meta']);

function expectObject(payload, endpoint) {
  let value = payload;
  if (value && typeof value === 'object' && !Array.isArray(value) && value.data && typeof value.data === 'object'
    && !Array.isArray(value.data) && Object.keys(value).every((key) => ENVELOPE_KEYS.has(key))) {
    value = value.data;
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ApiError(`Invalid response from ${endpoint}: expected an object.`, { endpoint });
  }
  return value;
}


function expectArray(payload, endpoint) {
  const list = Array.isArray(payload)
    ? payload
    : pick(payload, 'content', 'data', 'items', 'results', 'value');

  if (!Array.isArray(list)) {
    throw new ApiError(
      `Invalid response from ${endpoint}: expected a list.`,
      { endpoint }
    );
  }

  return list;
}


export function adaptRun(run, index = 0) {
  const id = requireId(run ?? {}, ['id', 'runId'], `run (index ${index})`, 'runs');
  const firstSeen = pick(run, 'firstSeen', 'startedAt', 'start');
  const lastSeen = pick(run, 'lastSeen', 'endedAt', 'end');
  const range = [shortUtc(firstSeen), shortUtc(lastSeen)].filter(Boolean).join(' - ');
  return {
    ...run,
    id,
    label: pick(run, 'label', 'name') ?? `Run ${id}`,
    date: run.date ?? (firstSeen ? String(firstSeen).slice(0, 10) : null),
    timeRange: run.timeRange ?? (range || 'Unavailable'),
    eventsIngested: toFiniteNumber(pick(run, 'eventsIngested', 'eventCount', 'events')),
    normalizedEvents: toFiniteNumber(run.normalizedEvents),
    correlatedEvents: toFiniteNumber(run.correlatedEvents),
    riskTrend: Array.isArray(run.riskTrend) ? run.riskTrend.map((value) => toFiniteNumber(value)).filter((value) => value !== null) : null,
  };
}

export function adaptStats(payload) {
  const stats = expectObject(payload, 'stats');
  const num = (...keys) => toFiniteNumber(pick(stats, ...keys), undefined);
  return {
    ...stats,
    events: num('events', 'eventCount', 'eventsIngested'),
    alerts: num('alerts', 'alertCount'),
    incidents: num('incidents', 'incidentCount'),
    activeIncidents: num('activeIncidents'),
    criticalIncidents: num('criticalIncidents'),
    highestRisk: num('highestRisk', 'maxRisk'),
    correlatedEvents: num('correlatedEvents'),
    topRisky: Array.isArray(stats.topRisky) ? stats.topRisky : (Array.isArray(stats.topRiskyEntities) ? stats.topRiskyEntities : undefined),
    alertsByRule: Array.isArray(stats.alertsByRule) ? stats.alertsByRule : undefined,
  };
}

export function adaptAlert(alert, runId) {
  const id = requireId(alert ?? {}, ['id', 'alertId'], 'alert', 'alerts');
  const rawTime = pick(alert, 'timestamp', 'eventTime', 'createdAt', 'time');
  const timestamp = isIso(rawTime) ? rawTime : null;
  return {
    ...alert,
    id,
    runId: alert.runId ?? runId,
    incidentId: pick(alert, 'incidentId') ?? null,
    title: pick(alert, 'title', 'name', 'ruleName') ?? `Alert ${id}`,
    description: alert.description ?? '',
    stage: pick(alert, 'stage', 'tactic') ?? null,
    source: pick(alert, 'source', 'sourceType') ?? null,
    timestamp,
    time: typeof alert.time === 'string' && !isIso(alert.time) ? alert.time : (shortUtc(rawTime) ?? '—'),
    severity: alert.severity ?? null,
    risk: toFiniteNumber(pick(alert, 'risk', 'riskScore', 'score')),
    status: alert.status ?? 'Unavailable',
    ruleId: alert.ruleId ?? null,
    ruleName: alert.ruleName ?? null,
  };
}

export function adaptIncident(incident, runId) {
  const id = requireId(incident ?? {}, ['id', 'incidentId'], 'incident', 'incidents');
  const first = pick(incident, 'firstSeen', 'startedAt', 'createdAt');
  const last = pick(incident, 'lastSeen', 'endedAt', 'updatedAt');
  return {
    ...incident,
    id,
    runId: incident.runId ?? runId,
    title: pick(incident, 'title', 'name') ?? `Incident ${id}`,
    severity: incident.severity ?? null,
    riskScore: toFiniteNumber(pick(incident, 'riskScore', 'risk', 'score')),
    status: incident.status ?? null,
    firstSeen: shortUtc(first) ?? 'Unavailable',
    lastSeen: shortUtc(last) ?? 'Unavailable',
    firstSeenAt: isIso(first) ? first : null,
    lastSeenAt: isIso(last) ? last : null,
    alertCount: toFiniteNumber(incident.alertCount),
    stageCount: toFiniteNumber(incident.stageCount),
    correlationConfidence: toFiniteNumber(pick(incident, 'correlationConfidence', 'confidence')),
    affectedAssets: asArray(pick(incident, 'affectedAssets', 'assets')).map(String),
  };
}

function adaptStage(stage, index) {
  const id = String(pick(stage, 'id', 'stageId') ?? index + 1).padStart(2, '0');
  const timestamp = pick(stage, 'timestamp', 'time');
  const detail = pick(stage, 'detail', 'explanation', 'description') ?? null;
  return {
    ...stage,
    id,
    name: pick(stage, 'name', 'tactic') ?? `Stage ${id}`,
    status: stage.status ?? 'Unavailable',
    risk: toFiniteNumber(pick(stage, 'risk', 'riskScore')),
    source: pick(stage, 'source', 'sourceType') ?? null,
    host: stage.host ?? '—',
    timestamp: isIso(timestamp) ? timestamp : null,
    time: typeof stage.time === 'string' && !isIso(stage.time) ? stage.time : (shortUtc(timestamp) ?? '—'),
    detail,
    explanation: detail,
    mitreTechniqueIds: asArray(stage.mitreTechniqueIds),
    relatedAlertIds: asArray(stage.relatedAlertIds),
    relatedEventIds: asArray(stage.relatedEventIds),
    warnings: asArray(stage.warnings),
  };
}

function adaptTimelineEvent(event, stages) {
  const id = requireId(event ?? {}, ['id', 'eventId'], 'timeline event', 'incident');
  const stageName = String(event.stage ?? '').toLowerCase();
  const stageId = event.stageId ?? stages.find((stage) => stage.name.toLowerCase() === stageName)?.id ?? null;
  const timestamp = pick(event, 'timestamp', 'eventTime', 'time');
  return {
    ...event,
    id,
    title: pick(event, 'title', 'description') ?? id,
    timestamp: isIso(timestamp) ? timestamp : null,
    stageId: stageId === null ? null : String(stageId).padStart(2, '0'),
    source: pick(event, 'source', 'sourceType') ?? null,
    severity: event.severity ?? null,
    description: event.description ?? null,
    whyFlagged: event.whyFlagged ?? null,
    relatedEntityIds: asArray(event.relatedEntityIds),
    relatedAlertIds: asArray(event.relatedAlertIds),
  };
}

export function adaptGraph(payload) {
  const graph = payload && typeof payload === 'object' ? payload : {};
  const nodes = asArray(graph.nodes).map((node, index) => {
    const nodeId = String(pick(node, 'nodeId', 'id') ?? `node:${index}`);
    return {
      ...node,
      nodeId,
      entityType: pick(node, 'entityType', 'type') ?? 'Asset',
      displayLabel: String(pick(node, 'displayLabel', 'label', 'name') ?? nodeId),
      relatedStageIds: asArray(node.relatedStageIds).map((value) => String(value).padStart(2, '0')),
      relatedAlertIds: asArray(node.relatedAlertIds).map(String),
    };
  });
  const edges = asArray(graph.edges).map((edge, index) => ({
    ...edge,
    edgeId: String(pick(edge, 'edgeId', 'id') ?? `edge:${index}`),
    sourceNodeId: String(pick(edge, 'sourceNodeId', 'source') ?? ''),
    targetNodeId: String(pick(edge, 'targetNodeId', 'target') ?? ''),
    relatedEventId: pick(edge, 'relatedEventId', 'eventId') ?? null,
    relatedAlertId: pick(edge, 'relatedAlertId', 'alertId') ?? null,
    stage: edge.stage ?? null,
    stageId: edge.stageId == null ? null : String(edge.stageId).padStart(2, '0'),
    relationshipLabel: pick(edge, 'relationshipLabel', 'label') ?? 'related to',
    timestamp: pick(edge, 'timestamp', 'time') ?? null,
  }));
  const edgesHaveRecordedLinks = edges.length > 0
    && edges.every((edge) => edge.relatedAlertId && edge.stageId);
  return {
    nodes,
    edges,
    relationshipStatus: graph.relationshipStatus ?? (edgesHaveRecordedLinks ? 'available' : edges.length > 0 ? 'partial' : 'unavailable'),
    unavailableRelationships: asArray(graph.unavailableRelationships),
  };
}

function adaptRisk(risk, incident) {
  const source = risk && typeof risk === 'object' ? risk : {};
  const raw = source.inputs ?? source;
  const inputOf = (...keys) => {
    const entry = pick(raw, ...keys);
    const value = toFiniteNumber(entry && typeof entry === 'object' ? entry.value : entry);
    return { value, status: value === null ? 'unavailable' : 'available', sourceValue: entry && typeof entry === 'object' ? entry.sourceValue ?? null : null };
  };
  const anomalySource = source.anomalySource ?? null;
  const reportedAnomalyScore = inputOf('anomalyScore');
 const anomalyScoreInput = ['ML', 'ISOLATION_FOREST', 'FALLBACK'].includes(
  String(anomalySource).toUpperCase()
)
    ? reportedAnomalyScore
    : { value: null, status: 'unavailable', sourceValue: reportedAnomalyScore.value };
  const inputs = {
    severityWeight: inputOf('severityWeight'),
    anomalyScore: anomalyScoreInput,
    anomalyFactor: inputOf('anomalyFactor'),
    assetCriticality: inputOf('assetCriticality'),
    stageMultiplier: inputOf('stageMultiplier'),
  };
  if (inputs.severityWeight.value === null) inputs.severityWeight.sourceValue ??= incident.severity;
  const computed = computeRiskScore({
    severityWeight: inputs.severityWeight.value,
    anomalyFactor: inputs.anomalyFactor.value,
    assetCriticality: inputs.assetCriticality.value,
    stageMultiplier: inputs.stageMultiplier.value,
  });
  const score = toFiniteNumber(source.riskScore ?? source.score ?? incident.riskScore);
  return {
    score,
    scoreSource: source.scoreSource
      ?? (source.riskScore !== undefined ? 'scoreBreakdown.riskScore reported by the API'
        : source.severityWeight !== undefined ? 'scoreBreakdown reported by the API'
        : 'incident risk score reported by the API'),
    formula: source.formula ?? 'risk = severity_weight × anomaly_factor × asset_criticality × stage_multiplier',
    inputs,
    weightedContributions: asArray(source.weightedContributions),
    anomalyFactor: toFiniteNumber(source.anomalyFactor),
    anomalySource,
    neutralAnomalyInput: String(anomalySource).toUpperCase() === 'NONE' ? reportedAnomalyScore.value : null,
    anomalyReasons: asArray(source.anomalyReasons).map(String),
    computedScore: computed,
    calculationStatus: computed === null ? 'unavailable inputs; reported score retained' : `inputs available; computed score ${computed}`,
  };
}

export function adaptIncidentDetail(payload) {
  const root = expectObject(payload, 'incident');
  const incident = adaptIncident(root.incident ?? root, root.runId);
  const stages = asArray(root.stages ?? root.attackChain).map(adaptStage);
  const timeline = asArray(root.timeline ?? root.events)
    .map((event) => adaptTimelineEvent(event, stages))
    .sort((left, right) => toEpoch(left.timestamp) - toEpoch(right.timestamp) || left.id.localeCompare(right.id));
  const run = root.run && typeof root.run === 'object'
    ? adaptRun({ ...root.run, id: root.run.id ?? root.run.runId ?? incident.runId ?? 'run' })
    : { id: incident.runId ?? 'run', label: incident.runId ? `Run ${incident.runId}` : 'Active run' };
  return {
    run,
    incident,
    stages,
    timeline,
    attackGraph: adaptGraph(root.attackGraph ?? root.graph),
    risk: adaptRisk(root.risk ?? root.scoreBreakdown, incident),
    actions: Array.isArray(root.actions) ? root.actions : null,
    analystNotes: typeof root.analystNotes === 'string' ? root.analystNotes : null,
    dataWarnings: asArray(root.dataWarnings).map(String),
  };
}

export function adaptEvent(event, runId) {
  const id = requireId(event ?? {}, ['id', 'eventId'], 'event', 'events');
  const rawTime = pick(event, 'timestamp', 'eventTime', 'time');
  const timestamp = isIso(rawTime) ? rawTime : null;
  return {
    ...event,
    id,
    runId: event.runId ?? runId,
    timestamp,
    time: typeof event.time === 'string' && !isIso(event.time) ? event.time : clockTime(timestamp),
    source: pick(event, 'source', 'sourceType') ?? null,
    severity: event.severity ?? null,
    score: toFiniteNumber(pick(event, 'score', 'riskScore', 'anomalyScore')),
    stage: event.stage ?? null,
    incidentId: event.incidentId ?? null,
    title: pick(event, 'title', 'description', 'eventType') ?? null,
    description: event.description ?? event.raw ?? null,
    whyFlagged: event.whyFlagged ?? null,
    mitreTechniqueIds: asArray(event.mitreTechniqueIds),
    relatedEventIds: asArray(event.relatedEventIds),
    relatedAlertIds: asArray(event.relatedAlertIds),
    relatedEntityIds: asArray(event.relatedEntityIds),
    relatedAlerts: asArray(event.relatedAlerts),
    relatedEntities: asArray(event.relatedEntities),
  };
}

export function adaptRiskSample(sample, runId) {
  const record = expectObject(sample, 'risk samples');
  return {
    ...record,
    runId: record.runId ?? runId,
    observedAt: isIso(record.observedAt) ? record.observedAt : null,
    riskScore: toFiniteNumber(record.riskScore),
    anomalySource: record.anomalySource ?? 'Unavailable',
    incidentCount: toFiniteNumber(record.incidentCount),
  };
}

// ------------------------------------------------------------------------------------------------
// Event filtering / sorting (mock "server" + browser-side fallback for filters the API lacks)
// ------------------------------------------------------------------------------------------------

const UNAVAILABLE = '__unavailable__';

function sortEvents(events, sortOrder = 'newest') {
  const direction = sortOrder === 'oldest' ? 1 : -1;
  return [...events].sort((left, right) => {
    const leftTime = Date.parse(left.timestamp || '');
    const rightTime = Date.parse(right.timestamp || '');
    const leftValid = Number.isFinite(leftTime);
    const rightValid = Number.isFinite(rightTime);
    if (leftValid && rightValid) return (direction * (leftTime - rightTime)) || String(left.id).localeCompare(String(right.id));
    if (leftValid) return -1;
    if (rightValid) return 1;
    return String(left.id).localeCompare(String(right.id));
  });
}

function filterEvents(events, params, only) {
  const use = (name) => !only || only.has(name);
  const query = String(params.q ?? '').trim();
  return events.filter((event) => {
    const day = typeof event.timestamp === 'string' ? event.timestamp.slice(0, 10) : null;
    return (!use('q') || matchesQuery(buildSearchText(event), query))
      && (!use('sourceType') || !params.sourceType || sevKey(event.source) === sevKey(params.sourceType))
      && (!use('severity') || !params.severity || sevKey(event.severity) === sevKey(params.severity))
      && (!use('stage') || !params.stage || (params.stage === UNAVAILABLE ? !event.stage : event.stage === params.stage))
      && (!use('incidentId') || !params.incidentId || (params.incidentId === UNAVAILABLE ? !event.incidentId : event.incidentId === params.incidentId))
      && (!use('from') || !params.from || (day && day >= params.from))
      && (!use('to') || !params.to || (day && day <= params.to));
  });
}

const unique = (values) => [...new Set(values.filter(Boolean))].sort();

function buildAvailableFilters(events) {
  return {
    severities: unique(events.map((event) => event.severity)),
    sources: unique(events.map((event) => event.source)),
    stages: unique(events.map((event) => event.stage)),
    incidents: unique(events.map((event) => event.incidentId)),
    hasUnavailableStage: events.some((event) => !event.stage),
    hasUnavailableIncident: events.some((event) => !event.incidentId),
    hasTimestamps: events.some((event) => event.timestamp),
  };
}

// Real mode only sees one page at a time, so remember every event seen per run: the filter
// dropdowns then keep their options instead of shrinking to whatever the last page contained.
const seenEventsByRun = new Map();
function rememberEvents(runId, events) {
  const seen = seenEventsByRun.get(runId) ?? new Map();
  events.forEach((event) => seen.set(event.id, { severity: event.severity, source: event.source, stage: event.stage, incidentId: event.incidentId, timestamp: event.timestamp }));
  seenEventsByRun.set(runId, seen);
  return buildAvailableFilters([...seen.values()]);
}

// ------------------------------------------------------------------------------------------------
// Public API (what the app calls)
// ------------------------------------------------------------------------------------------------

export function getApiConfiguration() {
  return {
    baseUrl: API_CONFIG.baseUrl,
    mockByDefault: API_CONFIG.useMock,
    mockEndpoints: ENDPOINT_NAMES.filter((endpoint) => shouldUseMock(endpoint)),
    realEndpointsRequested: [...API_CONFIG.realEndpoints],
    eventServerParams: [...API_CONFIG.eventServerParams],
  };
}

export async function getRuns() {
  if (shouldUseMock('runs')) return getMockRuns().map(adaptRun);
  return expectArray(await request('runs', ROUTES.runs()), 'runs').map(adaptRun);
}

export async function getRiskSamples(runId) {
  const id = assertValue(runId, 'runId');
  if (shouldUseMock('riskSamples')) {
    const run = getMockRuns().find((item) => item.id === id);
    if (!run) throw new ApiError(`Unknown mock run: ${id}`, { endpoint: 'riskSamples' });
    return asArray(run.riskTrend).map((riskScore, index) => ({
      runId: id,
      observedAt: null,
      riskScore: toFiniteNumber(riskScore),
      anomalySource: 'MOCK',
      incidentCount: null,
      sampleIndex: index,
    }));
  }
  return expectArray(
    await request('riskSamples', ROUTES.riskSamples(id)),
    'riskSamples',
  ).map((sample) => adaptRiskSample(sample, id));
}

export async function getStats(runId) {
  const id = assertValue(runId, 'runId');
  if (shouldUseMock('stats')) return getMockStats(id);
  return adaptStats(await request('stats', ROUTES.stats(), { query: { runId: id } }));
}

export async function getAlerts(runId) {
  const id = assertValue(runId, 'runId');
  if (shouldUseMock('alerts')) return getMockAlerts(id);
  return expectArray(await request('alerts', ROUTES.alerts(), { query: { runId: id } }), 'alerts').map((alert) => adaptAlert(alert, id));
}

export async function getIncidents(runId) {
  const id = assertValue(runId, 'runId');
  if (shouldUseMock('incidents')) return getMockIncidents(id);
  return expectArray(await request('incidents', ROUTES.incidents(), { query: { runId: id } }), 'incidents').map((incident) => adaptIncident(incident, id));
}

export async function getIncident(incidentId) {
  const id = assertValue(incidentId, 'incidentId');
  if (shouldUseMock('incident')) {
    const record = getIncidentHistory().find(({ incident }) => incident.id === id);
    if (!record) throw new ApiError(`Unknown incident: ${id}`, { endpoint: 'incident' });
    return getIncidentDetail(record.runId, id);
  }
  return adaptIncidentDetail(await request('incident', ROUTES.incident(id)));
}

export async function getGraph(incidentId) {
  const id = assertValue(incidentId, 'incidentId');
  if (shouldUseMock('graph')) return (await getIncident(id)).attackGraph;
  return adaptGraph(expectObject(await request('graph', ROUTES.graph(id)), 'graph'));
}

/**
 * Incident detail + attack graph in one call. The graph comes from the detail payload when it
 * has one, otherwise from the /graph route; a failing /graph route is reported as a data warning
 * instead of failing the whole page.
 */
export async function getIncidentBundle(incidentId) {
  const detail = await getIncident(incidentId);
  const risk = detail.risk ?? {};
  const riskInputNames = ['severityWeight', 'anomalyScore', 'anomalyFactor', 'assetCriticality', 'stageMultiplier'];
  const normalizedDetail = {
    ...detail,
    dataWarnings: Array.isArray(detail.dataWarnings) ? detail.dataWarnings : [],
    risk: {
      ...risk,
      anomalySource: risk.anomalySource ?? 'Unavailable',
      anomalyReasons: Array.isArray(risk.anomalyReasons) ? risk.anomalyReasons : [],
      inputs: Object.fromEntries(riskInputNames.map((name) => [name, risk.inputs?.[name] ?? { value: null }])),
    },
  };
  if (normalizedDetail.attackGraph?.nodes?.length > 0) return normalizedDetail;
  if (shouldUseMock('graph')) return normalizedDetail;
  try {
    const attackGraph = await getGraph(incidentId);
    return { ...normalizedDetail, attackGraph };
  } catch (error) {
    return { ...normalizedDetail, dataWarnings: [...normalizedDetail.dataWarnings, `Attack graph unavailable: ${error instanceof Error ? error.message : String(error)}`] };
  }
}

/** Everything the Overview page needs for one run, in one call. */
export async function getRunSnapshot(runId) {
  const id = assertValue(runId, 'runId');
  const [stats, alerts, incidents, eventsPage, riskSamples] = await Promise.all([
    getStats(id), getAlerts(id), getIncidents(id), getEvents({ runId: id, page: 0, size: DEFAULT_PAGE_SIZE }),
    getRiskSamples(id),
  ]);
  const primary = pickPrimaryIncident(incidents);
  let primaryDetail = null;
  let primaryError = null;
  if (primary) {
    try {
      primaryDetail = await getIncidentBundle(primary.id);
    } catch (error) {
      primaryError = error;
    }
  }
  return { stats, alerts, incidents, eventsPage, riskSamples, primaryDetail, primaryError };
}

export async function getEvents({
  runId,
  q = '',
  sourceType = '',
  severity = '',
  stage = '',
  incidentId = '',
  from = '',
  to = '',
  page = 0,
  size = DEFAULT_PAGE_SIZE,
  sortOrder = 'newest',
} = {}) {
  const id = assertValue(runId, 'runId');
  const currentPage = Number(page);
  const pageSize = Number(size);
  if (!Number.isInteger(currentPage) || currentPage < 0) throw new ApiError('page must be a non-negative integer.');
  if (!Number.isInteger(pageSize) || pageSize < 1) throw new ApiError('size must be a positive integer.');
  const params = { q: String(q ?? '').trim(), sourceType, severity, stage, incidentId, from, to };

  if (shouldUseMock('events')) {
    const allEvents = getLogExplorerEvents(id);
    const filtered = sortEvents(filterEvents(allEvents, params), sortOrder);
    const start = currentPage * pageSize;
    return {
      content: filtered.slice(start, start + pageSize),
      totalElements: filtered.length,
      totalPages: pageCount(filtered.length, pageSize),
      number: currentPage,
      size: pageSize,
      clientFiltered: false,
      availableFilters: buildAvailableFilters(allEvents),
    };
  }

  const server = API_CONFIG.eventServerParams;
  const query = { runId: id, page: currentPage, size: pageSize };
  Object.entries(params).forEach(([key, value]) => { if (server.has(key)) query[key] = value; });
  if (server.has('sortOrder')) query.sortOrder = sortOrder;

  const payload = await request('events', ROUTES.events(), { query });
  const list = expectArray(payload, 'events').map((event) => adaptEvent(event, id));
  const totalElements = toFiniteNumber(payload?.totalElements, list.length);
  const number = toFiniteNumber(payload?.number ?? payload?.page, currentPage);
  const sizeOut = toFiniteNumber(payload?.size, pageSize);

  const clientOnly = new Set(Object.keys(params).filter((key) => !server.has(key)));
  const clientFiltered = [...clientOnly].some((key) => params[key]);
  let content = filterEvents(list, params, clientOnly);
  if (!server.has('sortOrder')) content = sortEvents(content, sortOrder);

  return {
    content,
    totalElements,
    totalPages: toFiniteNumber(payload?.totalPages, pageCount(totalElements, sizeOut)),
    number,
    size: sizeOut,
    clientFiltered,
    availableFilters: payload?.availableFilters && typeof payload.availableFilters === 'object' ? payload.availableFilters : rememberEvents(id, list),
  };
}

export async function patchIncident(incidentId, data) {
  const id = assertValue(incidentId, 'incidentId');
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new ApiError('Incident update data must be an object.');
  if (shouldUseMock('patchIncident')) {
    const record = getIncidentHistory().find(({ incident }) => incident.id === id);
    if (!record) throw new ApiError(`Unknown incident: ${id}`, { endpoint: 'patchIncident' });
    return { ...record.incident, ...data, demoOnly: true, persisted: false };
  }
  return adaptIncident(expectObject(await request('patchIncident', ROUTES.patchIncident(id), { method: 'PATCH', body: data }), 'patchIncident'));
}

export async function approveAction(incidentId, actionId) {
  const id = assertValue(incidentId, 'incidentId');
  const requestedActionId = assertValue(actionId, 'actionId');
  if (shouldUseMock('approveAction')) {
    if (!getIncidentHistory().some(({ incident }) => incident.id === id)) throw new ApiError(`Unknown incident: ${id}`, { endpoint: 'approveAction' });
    return { id: requestedActionId, status: 'DEMO_SIMULATED', demoOnly: true, persisted: false };
  }
  return expectObject(await request('approveAction', ROUTES.approveAction(id, requestedActionId), { method: 'POST' }), 'approveAction');
}

