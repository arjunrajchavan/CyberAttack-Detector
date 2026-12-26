import { buildOverview } from '../lib/overview.js';

const runs = [
  {
    id: 'run-20261216-primary',
    date: '2026-12-16',
    label: 'Primary investigation · 16 Dec 2026',
    timeRange: '08:40–10:24 UTC',
    eventsIngested: 4820,
    normalizedEvents: 4612,
    correlatedEvents: 1120,
    riskTrend: [18, 24, 21, 33, 39, 36, 48, 57, 55, 69, 78, 94],
  },
  {
    id: 'run-20261215-identity',
    date: '2026-12-15',
    label: 'Identity review · 15 Dec 2026',
    timeRange: '07:15–09:42 UTC',
    eventsIngested: 3260,
    normalizedEvents: 3144,
    correlatedEvents: 840,
    riskTrend: [14, 20, 29, 25, 34, 43, 41, 56, 64, 72, 82],
  },
];

const alerts = [
  { id: 'ALT-701', runId: runs[0].id, incidentId: 'INC-2401', ruleId: 'SOC-DET-OUTBOUND-TRANSFER', ruleName: 'Unusual outbound transfer to a new destination', title: 'Unusual outbound transfer from finance storage', description: 'A new destination received a burst of finance archive reads after a privileged sign-in.', stage: 'Exfiltration', source: 'Cloud', time: '10:24 UTC', timestamp: '2026-12-16T10:24:31Z', severity: 'Critical', risk: 94, status: 'Investigating' },
  { id: 'ALT-700', runId: runs[0].id, incidentId: 'INC-2401', ruleId: 'SOC-DET-PRIVILEGE-CHANGE', ruleName: 'Privileged group membership changed', title: 'Privileged group membership changed', description: 'A finance service account was added to a high-privilege group outside its normal schedule.', stage: 'Privilege Escalation', source: 'Identity', time: '10:12 UTC', timestamp: '2026-12-16T10:12:19Z', severity: 'Critical', risk: 91, status: 'Investigating' },
  { id: 'ALT-699', runId: runs[0].id, incidentId: 'INC-2401', ruleId: 'SOC-DET-NEW-REMOTE-HOST', ruleName: 'First-seen remote host access', title: 'New remote access to reporting database', description: 'The finance workstation contacted a reporting database it had not accessed in the previous 30 days.', stage: 'Lateral Movement', source: 'Endpoint', time: '10:18 UTC', timestamp: '2026-12-16T10:18:55Z', severity: 'High', risk: 86, status: 'Contained' },
  { id: 'ALT-698', runId: runs[0].id, incidentId: 'INC-2401', ruleId: 'SOC-DET-FAILED-THEN-SUCCESS', ruleName: 'Repeated sign-in failures followed by success', title: 'Repeated sign-in failures followed by success', description: 'A burst of failed sign-ins was followed by a successful session from an unfamiliar device.', stage: 'Initial Access', source: 'Identity', time: '10:06 UTC', timestamp: '2026-12-16T10:06:44Z', severity: 'High', risk: 78, status: 'Investigating' },
  { id: 'ALT-697', runId: runs[0].id, incidentId: 'INC-2402', ruleId: 'SOC-DET-OFF-HOURS-ADMIN', ruleName: 'Administrator sign-in outside baseline', title: 'Unusual administrator sign-in time', description: 'An administrator account signed in outside its established activity window.', stage: 'Credential Access', source: 'Identity', time: '09:31 UTC', timestamp: '2026-12-16T09:31:08Z', severity: 'Medium', risk: 68, status: 'Open' },
  { id: 'ALT-696', runId: runs[0].id, incidentId: 'INC-2403', ruleId: 'SOC-DET-UNCOMMON-DNS', ruleName: 'Uncommon DNS lookup pattern', title: 'Uncommon DNS lookup pattern', description: 'A short sequence of uncommon DNS lookups was reviewed and resolved.', stage: 'Reconnaissance', source: 'Network', time: '09:04 UTC', timestamp: '2026-12-16T09:04:52Z', severity: 'Low', risk: 46, status: 'Resolved' },

  { id: 'ALT-501', runId: runs[1].id, incidentId: 'INC-2391', ruleId: 'SOC-DET-FAILED-THEN-SUCCESS', ruleName: 'Repeated sign-in failures followed by success', title: 'Repeated access attempts against remote gateway', description: 'A single source made repeated sign-in attempts before a valid session was established.', stage: 'Initial Access', source: 'Identity', time: '09:42 UTC', timestamp: '2026-12-15T09:42:11Z', severity: 'High', risk: 82, status: 'Open' },
  { id: 'ALT-500', runId: runs[1].id, incidentId: 'INC-2391', ruleId: 'SOC-DET-NEW-REMOTE-HOST', ruleName: 'First-seen remote host access', title: 'Service account accessed a new host', description: 'A service account authenticated to an application host outside its usual access pattern.', stage: 'Lateral Movement', source: 'Endpoint', time: '09:37 UTC', timestamp: '2026-12-15T09:37:40Z', severity: 'High', risk: 78, status: 'Investigating' },
  { id: 'ALT-499', runId: runs[1].id, incidentId: 'INC-2391', ruleId: 'SOC-DET-RARE-ADMIN-COMMAND', ruleName: 'Rare administrative command', title: 'Rare administrative command observed', description: 'A rare administrative command was observed during the same account session.', stage: 'Discovery', source: 'Endpoint', time: '09:35 UTC', timestamp: '2026-12-15T09:35:26Z', severity: 'Medium', risk: 70, status: 'Contained' },
  { id: 'ALT-498', runId: runs[1].id, incidentId: 'INC-2388', ruleId: 'SOC-DET-NEW-DEVICE', ruleName: 'Sign-in from a new device', title: 'Unusual sign-in from a new device', description: 'A low-risk sign-in anomaly was reviewed and marked resolved.', stage: 'Credential Access', source: 'Identity', time: '08:54 UTC', timestamp: '2026-12-15T08:54:02Z', severity: 'Low', risk: 54, status: 'Resolved' },
  { id: 'ALT-497', runId: runs[1].id, incidentId: 'INC-2388', ruleId: 'SOC-DET-TOKEN-REFRESH', ruleName: 'Unexpected application token refresh', title: 'Unexpected application token refresh', description: 'An application token refresh fell outside the normal pattern and was closed after review.', stage: 'Initial Access', source: 'Cloud', time: '08:41 UTC', timestamp: '2026-12-15T08:41:17Z', severity: 'Low', risk: 42, status: 'Resolved' },
];

const incidents = [
  { id: 'INC-2401', runId: runs[0].id, title: 'Finance account activity across multiple systems', severity: 'Critical', riskScore: 94, status: 'Investigating', firstSeen: '10:02 UTC', lastSeen: '10:24 UTC', alertCount: 4, stageCount: 7, correlationConfidence: 92, affectedAssets: ['finance-ws-14', 'db-report-02', 'storage-fin-01'] },
  { id: 'INC-2402', runId: runs[0].id, title: 'Off-hours administrator sign-in', severity: 'Medium', riskScore: 68, status: 'Open', firstSeen: '09:31 UTC', lastSeen: '09:34 UTC', alertCount: 1, stageCount: 2, correlationConfidence: 71, affectedAssets: ['idp-prod-01'] },
  { id: 'INC-2403', runId: runs[0].id, title: 'Uncommon DNS lookup pattern', severity: 'Low', riskScore: 46, status: 'Resolved', firstSeen: '09:04 UTC', lastSeen: '09:08 UTC', alertCount: 1, stageCount: 1, correlationConfidence: 64, affectedAssets: ['web-gateway-02'] },

  { id: 'INC-2391', runId: runs[1].id, title: 'Remote gateway access and service account activity', severity: 'High', riskScore: 82, status: 'Open', firstSeen: '09:28 UTC', lastSeen: '09:42 UTC', alertCount: 3, stageCount: 5, correlationConfidence: 84, affectedAssets: ['vpn-gateway-01', 'app-edge-03'] },
  { id: 'INC-2388', runId: runs[1].id, title: 'Resolved identity and token anomalies', severity: 'Low', riskScore: 54, status: 'Resolved', firstSeen: '08:41 UTC', lastSeen: '08:54 UTC', alertCount: 2, stageCount: 2, correlationConfidence: 69, affectedAssets: ['idp-prod-02'] },
];

const riskyEntities = [
  { id: 'entity-a1', runId: runs[0].id, name: '203.0.113.44', type: 'External IP', riskScore: 94, incidentCount: 1, context: 'Linked to the finance investigation' },
  { id: 'entity-a2', runId: runs[0].id, name: 'svc-finance', type: 'Service account', riskScore: 91, incidentCount: 2, context: 'Privileged access changed during the run' },
  { id: 'entity-a3', runId: runs[0].id, name: 'db-report-02', type: 'Database host', riskScore: 86, incidentCount: 1, context: 'New remote access and bulk reads' },
  { id: 'entity-b1', runId: runs[1].id, name: '198.51.100.27', type: 'External IP', riskScore: 82, incidentCount: 1, context: 'Repeated remote gateway access' },
  { id: 'entity-b2', runId: runs[1].id, name: 'svc-ops-review', type: 'Service account', riskScore: 78, incidentCount: 1, context: 'Accessed a new application host' },
  { id: 'entity-b3', runId: runs[1].id, name: 'app-edge-03', type: 'Application host', riskScore: 70, incidentCount: 1, context: 'Observed during the gateway investigation' },
];

const stageDefinitions = [
  { id: '01', name: 'Reconnaissance', mitreTechniqueIds: ['T1595'] },
  { id: '02', name: 'Initial Access', mitreTechniqueIds: ['T1078'] },
  { id: '03', name: 'Credential Access', mitreTechniqueIds: ['T1110'] },
  { id: '04', name: 'Privilege Escalation', mitreTechniqueIds: ['T1098'] },
  { id: '05', name: 'Lateral Movement', mitreTechniqueIds: ['T1021'] },
  { id: '06', name: 'Discovery', mitreTechniqueIds: ['T1087', 'T1003'] },
  { id: '07', name: 'Exfiltration', mitreTechniqueIds: ['T1048'] },
];

const attackStages = [
  { runId: runs[0].id, incidentId: 'INC-2401', id: '01', name: 'Reconnaissance', source: 'NETWORK', host: 'web-gateway-02', time: '10:02 UTC', risk: 58, status: 'Observed', detail: 'Unusual path probes preceded account activity.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '02', name: 'Initial Access', source: 'IDENTITY', host: 'vpn-gateway-01', time: '10:06 UTC', risk: 78, status: 'Observed', detail: 'Repeated sign-in failures were followed by a new successful session.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '03', name: 'Credential Access', source: 'IDENTITY', host: 'idp-prod-01', time: '10:08 UTC', risk: 82, status: 'Observed', detail: 'The session used an unfamiliar device and sign-in context.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '04', name: 'Privilege Escalation', source: 'IDENTITY', host: 'idp-prod-01', time: '10:12 UTC', risk: 91, status: 'Observed', detail: 'A finance service account received unexpected group membership.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '05', name: 'Lateral Movement', source: 'ENDPOINT', host: 'db-report-02', time: '10:18 UTC', risk: 86, status: 'Observed', detail: 'The finance workstation contacted a new reporting database.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '06', name: 'Discovery', source: 'DATABASE', host: 'db-report-02', time: '10:20 UTC', risk: 75, status: 'Observed', detail: 'A burst of catalogue and archive reads was recorded.' },
  { runId: runs[0].id, incidentId: 'INC-2401', id: '07', name: 'Exfiltration', source: 'CLOUD', host: 'storage-fin-01', time: '10:24 UTC', risk: 92, status: 'Observed', detail: 'A new destination received an unusual volume of finance archive data.' },

  { runId: runs[1].id, incidentId: 'INC-2391', id: '01', name: 'Reconnaissance', source: 'NETWORK', host: 'vpn-gateway-01', time: '09:28 UTC', risk: 49, status: 'Observed', detail: 'A short burst of gateway requests preceded authentication attempts.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '02', name: 'Initial Access', source: 'IDENTITY', host: 'vpn-gateway-01', time: '09:31 UTC', risk: 82, status: 'Observed', detail: 'Repeated access attempts were followed by a valid session.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '03', name: 'Credential Access', source: 'IDENTITY', host: 'idp-prod-02', time: '09:33 UTC', risk: 76, status: 'Observed', detail: 'The session involved an account not normally used on this gateway.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '04', name: 'Privilege Escalation', source: 'ENDPOINT', host: 'app-edge-03', time: '09:35 UTC', risk: 70, status: 'Observed', detail: 'A rare administrative command was observed; no privilege change was recorded.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '05', name: 'Lateral Movement', source: 'ENDPOINT', host: 'app-edge-03', time: '09:37 UTC', risk: 78, status: 'Observed', detail: 'A service account accessed a new application host.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '06', name: 'Discovery', source: 'ENDPOINT', host: '—', time: '—', risk: 0, status: 'Not observed', detail: 'No correlated discovery activity in this demo run.' },
  { runId: runs[1].id, incidentId: 'INC-2391', id: '07', name: 'Exfiltration', source: 'CLOUD', host: '—', time: '—', risk: 0, status: 'Not observed', detail: 'No correlated exfiltration activity in this demo run.' },
];

const eventsByRun = {
  [runs[0].id]: [
    { id: 'EV-A01', time: '10:24:31', source: 'CLOUD', description: 'Unusual outbound transfer from finance storage', severity: 'CRITICAL', score: 94, incidentId: 'INC-2401' },
    { id: 'EV-A02', time: '10:20:07', source: 'DATABASE', description: 'Archive catalogue read burst on db-report-02', severity: 'HIGH', score: 75, incidentId: 'INC-2401' },
    { id: 'EV-A03', time: '10:18:55', source: 'ENDPOINT', description: 'New remote access to reporting database', severity: 'HIGH', score: 86, incidentId: 'INC-2401' },
    { id: 'EV-A04', time: '10:12:19', source: 'IDENTITY', description: 'Finance service account group membership changed', severity: 'CRITICAL', score: 91, incidentId: 'INC-2401' },
    { id: 'EV-A05', time: '10:06:44', source: 'IDENTITY', description: 'Sign-in failures followed by a new successful session', severity: 'HIGH', score: 78, incidentId: 'INC-2401' },
    { id: 'EV-A06', time: '09:04:52', source: 'NETWORK', description: 'Uncommon DNS lookup pattern reviewed', severity: 'INFO', score: 46, incidentId: 'INC-2403' },
  ],
  [runs[1].id]: [
    { id: 'EV-B01', time: '09:42:11', source: 'IDENTITY', description: 'Repeated access attempts against remote gateway', severity: 'HIGH', score: 82, incidentId: 'INC-2391' },
    { id: 'EV-B02', time: '09:37:40', source: 'ENDPOINT', description: 'Service account accessed a new application host', severity: 'HIGH', score: 78, incidentId: 'INC-2391' },
    { id: 'EV-B03', time: '09:35:26', source: 'ENDPOINT', description: 'Rare administrative command observed', severity: 'MEDIUM', score: 70, incidentId: 'INC-2391' },
    { id: 'EV-B04', time: '08:54:02', source: 'IDENTITY', description: 'Unusual sign-in from a new device reviewed', severity: 'INFO', score: 54, incidentId: 'INC-2388' },
    { id: 'EV-B05', time: '08:41:17', source: 'CLOUD', description: 'Unexpected application token refresh resolved', severity: 'INFO', score: 42, incidentId: 'INC-2388' },
  ],
};

const supportedGraphRelationships = [
  {
    alertId: 'ALT-699',
    eventId: 'EV-A03',
    sourceAsset: 'finance-ws-14',
    targetAsset: 'db-report-02',
    relationshipLabel: 'contacted',
  },
  {
    alertId: 'ALT-500',
    eventId: 'EV-B02',
    sourceEntityId: 'entity-b2',
    targetEntityId: 'entity-b3',
    relationshipLabel: 'accessed',
  },
];

function normalizeTimestamp(run, time) {
  const match = typeof time === 'string' && time.match(/^(\d{2}:\d{2})(?::(\d{2}))?(?: UTC)?$/);
  if (!match) return null;
  return `${run.date}T${match[1]}${match[2] ? `:${match[2]}` : ''}Z`;
}

function getIncidentTimeline(run, incidentId) {
  const runAlerts = alerts.filter((alert) => alert.runId === run.id && alert.incidentId === incidentId);
  return (eventsByRun[run.id] || [])
    .filter((event) => event.incidentId === incidentId)
    .map((event) => {
      const timestamp = normalizeTimestamp(run, event.time);
      const relatedAlert = runAlerts.find((alert) => alert.timestamp === timestamp);
      const eventMinute = timestamp?.slice(0, 16);
      const matchingStoredStages = attackStages.filter((stage) => (
        stage.runId === run.id
        && stage.incidentId === incidentId
        && normalizeTimestamp(run, stage.time)?.slice(0, 16) === eventMinute
      ));
      const storedStage = !relatedAlert && matchingStoredStages.length === 1 ? matchingStoredStages[0] : null;
      const stage = stageDefinitions.find((definition) => definition.name === relatedAlert?.stage)
        ?? stageDefinitions.find((definition) => definition.id === storedStage?.id);
      return {
        id: event.id,
        incidentId: event.incidentId,
        timestamp,
        stageId: stage?.id ?? null,
        title: relatedAlert?.title ?? event.description,
        source: event.source,
        severity: event.severity,
        description: event.description,
        whyFlagged: relatedAlert?.description ?? storedStage?.detail ?? null,
        relatedEntityIds: [],
        relatedAlertIds: relatedAlert ? [relatedAlert.id] : [],
      };
    })
    .sort((left, right) => (left.timestamp || '').localeCompare(right.timestamp || '') || left.id.localeCompare(right.id));
}

function getIncidentStages(run, incident, timeline) {
  const storedStages = attackStages.filter((stage) => stage.runId === run.id && stage.incidentId === incident.id);
  const runAlerts = alerts.filter((alert) => alert.runId === run.id && alert.incidentId === incident.id);

  return stageDefinitions.map((definition) => {
    const stored = storedStages.find((stage) => stage.name === definition.name);
    const relatedAlerts = runAlerts.filter((alert) => alert.stage === definition.name);
    const relatedEvents = timeline.filter((event) => event.stageId === definition.id);
    const timestamp = normalizeTimestamp(run, stored?.time)
      ?? relatedAlerts[0]?.timestamp
      ?? relatedEvents[0]?.timestamp
      ?? null;
    const warnings = stored?.status === 'Not observed' && (relatedAlerts.length > 0 || relatedEvents.length > 0)
      ? [`Source stage is marked Not observed but has linked evidence: ${[...relatedAlerts.map((alert) => alert.id), ...relatedEvents.map((event) => event.id)].join(', ')}.`]
      : [];

    return {
      id: definition.id,
      incidentId: incident.id,
      name: definition.name,
      mitreTechniqueIds: definition.mitreTechniqueIds,
      timestamp,
      status: stored?.status ?? (relatedAlerts.length > 0 || relatedEvents.length > 0 ? 'Observed' : 'Unavailable'),
      relatedAlertIds: relatedAlerts.map((alert) => alert.id),
      relatedEventIds: relatedEvents.map((event) => event.id),
      explanation: stored?.detail ?? relatedAlerts[0]?.description ?? relatedEvents[0]?.description ?? null,
      source: stored?.source ?? relatedAlerts[0]?.source.toUpperCase() ?? 'UNAVAILABLE',
      host: stored?.host ?? '—',
      time: stored?.time ?? relatedAlerts[0]?.time ?? '—',
      risk: stored?.risk ?? relatedAlerts[0]?.risk ?? 0,
      detail: stored?.detail ?? relatedAlerts[0]?.description ?? relatedEvents[0]?.description ?? null,
      warnings,
    };
  });
}

function getAttackGraph(run, incident, stages, timeline) {
  const runAlerts = alerts.filter((alert) => alert.runId === run.id && alert.incidentId === incident.id);
  const relationships = supportedGraphRelationships.filter((relationship) => (
    runAlerts.some((alert) => alert.id === relationship.alertId)
    && timeline.some((event) => event.id === relationship.eventId)
  ));
  const nodesByLabel = new Map();

  const addNode = (label, entity) => {
    if (!label || label === '—') return;
    const existing = nodesByLabel.get(label);
    const relatedStageIds = new Set(existing?.relatedStageIds ?? []);
    stages.filter((stage) => stage.host === label).forEach((stage) => relatedStageIds.add(stage.id));
    relationships.forEach((relationship) => {
      const isRelatedEntity = relationship.sourceEntityId === entity?.id || relationship.targetEntityId === entity?.id;
      const isRelatedAsset = relationship.sourceAsset === label || relationship.targetAsset === label;
      if (!isRelatedEntity && !isRelatedAsset) return;
      const alert = runAlerts.find((item) => item.id === relationship.alertId);
      const definition = stageDefinitions.find((item) => item.name === alert?.stage);
      if (definition) relatedStageIds.add(definition.id);
    });

    nodesByLabel.set(label, {
      nodeId: existing?.nodeId ?? entity?.id ?? `asset:${incident.id}:${label}`,
      entityType: entity?.type ?? existing?.entityType ?? 'Asset',
      displayLabel: label,
      relatedStageIds: stageDefinitions
        .filter((definition) => relatedStageIds.has(definition.id))
        .map((definition) => definition.id),
    });
  };

  incident.affectedAssets.forEach((asset) => {
    const entity = riskyEntities.find((item) => item.runId === run.id && item.name === asset);
    addNode(asset, entity);
  });
  stages.forEach((stage) => {
    const entity = riskyEntities.find((item) => item.runId === run.id && item.name === stage.host);
    addNode(stage.host, entity);
  });
  relationships.forEach((relationship) => {
    [relationship.sourceEntityId, relationship.targetEntityId].filter(Boolean).forEach((entityId) => {
      const entity = riskyEntities.find((item) => item.runId === run.id && item.id === entityId);
      if (entity) addNode(entity.name, entity);
    });
  });

  const nodes = [...nodesByLabel.values()];
  const nodeIdForLabel = (label) => nodesByLabel.get(label)?.nodeId;
  const edges = relationships.map((relationship) => {
    const alert = runAlerts.find((item) => item.id === relationship.alertId);
    const event = timeline.find((item) => item.id === relationship.eventId);
    const sourceEntity = relationship.sourceEntityId
      ? riskyEntities.find((item) => item.runId === run.id && item.id === relationship.sourceEntityId)
      : null;
    const targetEntity = relationship.targetEntityId
      ? riskyEntities.find((item) => item.runId === run.id && item.id === relationship.targetEntityId)
      : null;
    const sourceNodeId = sourceEntity?.id ?? nodeIdForLabel(relationship.sourceAsset);
    const targetNodeId = targetEntity?.id ?? nodeIdForLabel(relationship.targetAsset);

    if (!alert || !event || !sourceNodeId || !targetNodeId) {
      throw new RangeError(`Incomplete graph evidence for alert ${relationship.alertId}.`);
    }

    return {
      edgeId: `edge:${alert.id}`,
      sourceNodeId,
      targetNodeId,
      relatedEventId: event.id,
      relatedAlertId: alert.id,
      relationshipLabel: relationship.relationshipLabel,
      timestamp: event.timestamp,
    };
  });
  const connectedEventIds = new Set(edges.map((edge) => edge.relatedEventId));

  const normalizedTimeline = timeline.map((event) => {
    const relatedEntityIds = new Set();
    const eventText = [event.title, event.description, event.whyFlagged].filter(Boolean).join(' ').toLowerCase();
    nodes.forEach((node) => {
      if (eventText.includes(node.displayLabel.toLowerCase())) relatedEntityIds.add(node.nodeId);
    });
    const stage = stages.find((item) => item.id === event.stageId);
    const stageNodeId = stage ? nodeIdForLabel(stage.host) : null;
    if (stageNodeId) relatedEntityIds.add(stageNodeId);
    edges.filter((edge) => edge.relatedEventId === event.id).forEach((edge) => {
      relatedEntityIds.add(edge.sourceNodeId);
      relatedEntityIds.add(edge.targetNodeId);
    });
    return { ...event, relatedEntityIds: [...relatedEntityIds] };
  });

  return {
    nodes,
    edges,
    relationshipStatus: edges.length > 0 ? 'partial' : 'unavailable',
    unavailableRelationships: timeline
      .filter((event) => !connectedEventIds.has(event.id))
      .map((event) => ({
        relatedEventId: event.id,
        status: 'unavailable',
        reason: 'The mock evidence does not identify both relationship endpoints.',
      })),
    timeline: normalizedTimeline,
  };
}

function getRiskScoreData(incident) {
  const unavailableInput = (sourceValue = null) => ({
    value: null,
    status: 'unavailable',
    sourceValue,
  });

  return {
    score: incident.riskScore,
    scoreSource: 'incident.riskScore mock value; preserved without recalculation',
    formula: 'risk = severity_weight × anomaly_score × asset_criticality × stage_multiplier',
    inputs: {
      severityWeight: unavailableInput(incident.severity),
      anomalyScore: unavailableInput(),
      assetCriticality: unavailableInput(),
      stageMultiplier: unavailableInput(),
    },
    weightedContributions: [],
    calculationStatus: 'unavailable inputs; existing score retained',
  };
}

export function getMockRuns() {
  return runs;
}

export function getIncidentHistory() {
  return incidents.map((incident) => {
    const run = runs.find((item) => item.id === incident.runId);
    if (!run) {
      throw new RangeError(`Unknown demo run for incident ${incident.id}: ${incident.runId}`);
    }

    return {
      runId: run.id,
      runLabel: run.label,
      runDate: run.date,
      incident,
    };
  });
}

export function getMockAlerts(runId) {
  return alerts.filter((item) => item.runId === runId);
}

export function getMockIncidents(runId) {
  return incidents.filter((item) => item.runId === runId);
}

export function getMockEntities(runId) {
  return riskyEntities.filter((item) => item.runId === runId);
}

export function getMockStats(runId) {
  const run = runs.find((item) => item.id === runId);
  if (!run) throw new RangeError(`Unknown demo run: ${runId}`);
  const dashboard = buildOverview({
    run,
    alerts: getMockAlerts(runId),
    incidents: getMockIncidents(runId),
    entities: getMockEntities(runId),
  });
  return {
    events: dashboard.metrics.eventsIngested,
    alerts: dashboard.metrics.alertCount,
    incidents: dashboard.metrics.incidentCount,
    activeIncidents: dashboard.metrics.activeIncidents,
    highestRisk: dashboard.metrics.highestRisk,
    correlatedEvents: dashboard.metrics.correlatedEvents,
    criticalIncidents: dashboard.incidents.filter((incident) => incident.severity === 'Critical').length,
    topRisky: dashboard.entities.map((entity) => ({
      id: entity.id,
      name: entity.name,
      type: entity.type,
      score: entity.riskScore ?? entity.score,
      context: entity.context,
    })),
    alertsByRule: dashboard.alertsByRule.map(({ ruleId, ruleName, count }) => ({ ruleId, ruleName, count })),
  };
}

export function getIncidentDetail(runId, incidentId) {
  const run = runs.find((item) => item.id === runId);
  if (!run) {
    throw new RangeError(`Unknown demo run: ${runId}`);
  }

  const incident = incidents.find((item) => item.runId === runId && item.id === incidentId);
  if (!incident) {
    throw new RangeError(`Unknown incident ${incidentId} in demo run ${runId}.`);
  }

  const timeline = getIncidentTimeline(run, incident.id);
  const stages = getIncidentStages(run, incident, timeline);
  const graph = getAttackGraph(run, incident, stages, timeline);

  return {
    run,
    incident,
    stages,
    timeline: graph.timeline,
    attackGraph: {
      nodes: graph.nodes,
      edges: graph.edges,
      relationshipStatus: graph.relationshipStatus,
      unavailableRelationships: graph.unavailableRelationships,
    },
    risk: getRiskScoreData(incident),
    dataWarnings: stages.flatMap((stage) => stage.warnings.map((warning) => `${stage.name}: ${warning}`)),
  };
}

export function getLogEvents(runId) {
  const events = eventsByRun[runId];
  if (!events) {
    throw new RangeError(`No demo event data for run: ${runId}`);
  }
  return events;
}

export function getLogExplorerEvents(runId) {
  const events = getLogEvents(runId);
  const run = runs.find((item) => item.id === runId);
  if (!run) {
    throw new RangeError(`Unknown demo run: ${runId}`);
  }
  const detailsByIncidentId = new Map();

  return events.map((event) => {
    if (!event.incidentId) {
      return {
        ...event,
        title: event.description ?? null,
        timestamp: normalizeTimestamp(run, event.time),
        stage: null,
        mitreTechniqueIds: [],
        whyFlagged: null,
        relatedAlertIds: [],
        relatedAlerts: [],
        relatedEntityIds: [],
        relatedEntities: [],
      };
    }

    let detail = detailsByIncidentId.get(event.incidentId);
    if (!detail) {
      detail = getIncidentDetail(runId, event.incidentId);
      detailsByIncidentId.set(event.incidentId, detail);
    }

    const timelineEvent = detail.timeline.find((item) => item.id === event.id);
    const stage = detail.stages.find((item) => item.id === timelineEvent?.stageId);
    const relatedAlertIds = timelineEvent?.relatedAlertIds ?? [];
    const relatedEntityIds = timelineEvent?.relatedEntityIds ?? [];
    const relatedAlerts = relatedAlertIds
      .map((alertId) => alerts.find((alert) => alert.runId === runId && alert.id === alertId))
      .filter(Boolean);
    const relatedEntities = relatedEntityIds
      .map((entityId) => detail.attackGraph.nodes.find((node) => node.nodeId === entityId))
      .filter(Boolean);

    return {
      ...event,
      timestamp: timelineEvent?.timestamp ?? normalizeTimestamp(run, event.time),
      stage: stage?.name ?? null,
      mitreTechniqueIds: stage?.mitreTechniqueIds ?? [],
      title: timelineEvent?.title ?? event.description ?? null,
      source: timelineEvent?.source ?? event.source ?? null,
      severity: timelineEvent?.severity ?? event.severity ?? null,
      description: timelineEvent?.description ?? event.description ?? null,
      whyFlagged: timelineEvent?.whyFlagged ?? null,
      relatedAlertIds,
      relatedAlerts,
      relatedEntityIds,
      relatedEntities,
    };
  });
}
