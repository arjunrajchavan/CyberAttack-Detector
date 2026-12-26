import { useCallback, useMemo, useRef, useState } from 'react';
import { useModalA11y } from '../hooks/useModalA11y.js';
import { formatUtc, sevKey } from '../lib/format.js';
import { rectEdgePoint } from '../lib/math.js';
import './IncidentDetailPage.css';

const severityClass = sevKey;
const formatTimestamp = formatUtc;

function statusClass(status) {
  if (status === 'Observed') return 'observed';
  if (status === 'Not observed') return 'not-observed';
  return 'unavailable';
}

function IncidentSummary({ detail }) {
  const { incident, risk } = detail;

  return <section className="panel incident-summary">
    <div className="incident-summary-heading">
      <div>
        <span className="eyebrow">{incident.id} · INCIDENT DETAIL</span>
        <h2>{incident.title}</h2>
        <div className="incident-summary-badges">
          <span className={`severity ${severityClass(incident.severity)}`}>{incident.severity}</span>
          <span className="incident-status">{incident.status}</span>
        </div>
      </div>
      <div
        className="incident-risk-gauge"
        role="img"
        aria-label={`Existing incident risk score ${risk.score ?? 'unavailable'} out of 100`}
        style={risk.score == null ? undefined : { '--risk-progress': `${risk.score}%` }}
      >
        <div><strong>{risk.score ?? 'Unavailable'}</strong><span>{risk.score == null ? 'RISK' : 'RISK / 100'}</span></div>
      </div>
    </div>
    <dl className="incident-summary-facts">
      <div><dt>First seen</dt><dd>{incident.firstSeen}</dd></div>
      <div><dt>Last seen</dt><dd>{incident.lastSeen}</dd></div>
      <div><dt>Correlation confidence</dt><dd>{incident.correlationConfidence == null ? 'Unavailable' : `${incident.correlationConfidence}%`}</dd></div>
      <div className="incident-assets-fact">
        <dt>Affected assets</dt>
        <dd>{incident.affectedAssets.length > 0
          ? incident.affectedAssets.map((asset) => <span className="incident-asset" key={asset}>{asset}</span>)
          : 'Not reported by API'}</dd>
      </div>
    </dl>
    <p className="incident-score-note">Reported incident score shown; no new score is calculated.</p>
  </section>;
}

function severityRank(severity) {
  return ({ critical: 4, high: 3, medium: 2, low: 1, info: 0 })[sevKey(severity)] ?? -1;
}

function activityTimestampValue(activity) {
  const timestamp = activity.event?.timestamp ?? activity.alerts[0]?.timestamp;
  const value = timestamp ? Date.parse(timestamp) : Number.NaN;
  return Number.isFinite(value) ? value : 0;
}

function buildActivities(detail, alerts, logs) {
  if (!detail) return [];

  const alertById = new Map(alerts
    .filter((alert) => alert.incidentId === detail.incident.id)
    .map((alert) => [alert.id, alert]));
  detail.timeline.forEach((event) => {
    const linkedAlert = alerts.find((alert) => alert.id === event.id);
    if (linkedAlert) alertById.set(linkedAlert.id, linkedAlert);
  });
  const incidentAlerts = [...alertById.values()];
  const logById = new Map(logs.map((log) => [log.id, log]));
  const representedAlertIds = new Set();
  const activities = detail.timeline.map((event) => {
    const alertIds = event.relatedAlertIds.length
      ? event.relatedAlertIds
      : alertById.has(event.id) ? [event.id] : [];
    const alertOnlyRecord = alertIds.includes(event.id);
    alertIds.forEach((alertId) => representedAlertIds.add(alertId));
    const linkedAlerts = alertIds.map((alertId) => alertById.get(alertId)).filter(Boolean);
    return {
      key: `event:${event.id}`,
      eventId: alertOnlyRecord ? null : event.id,
      event: alertOnlyRecord ? null : event,
      alerts: linkedAlerts,
      alertIds,
      log: alertOnlyRecord ? null : logById.get(event.id) ?? null,
      stage: detail.stages.find((stage) => stage.id === event.stageId) ?? null,
      title: event.title,
      severity: event.severity,
      source: event.source,
      timestamp: event.timestamp,
      explanation: event.whyFlagged || event.description,
    };
  });

  incidentAlerts
    .filter((alert) => !representedAlertIds.has(alert.id))
    .forEach((alert) => {
      activities.push({
        key: `alert:${alert.id}`,
        eventId: null,
        event: null,
        alerts: [alert],
        alertIds: [alert.id],
        log: null,
        stage: detail.stages.find((stage) => stage.name === alert.stage) ?? null,
        title: alert.title,
        severity: alert.severity,
        source: alert.source,
        timestamp: alert.timestamp,
        explanation: alert.description,
      });
    });

  return activities.sort((left, right) => (
    severityRank(right.severity) - severityRank(left.severity)
    || activityTimestampValue(right) - activityTimestampValue(left)
    || left.title.localeCompare(right.title)
  ));
}

function eventEntities(activity, detail) {
  const nodeById = new Map(detail.attackGraph.nodes.map((node) => [node.nodeId, node]));
  return (activity.event?.relatedEntityIds ?? [])
    .map((entityId) => nodeById.get(entityId))
    .filter(Boolean);
}

function getRelatedEvents(activity, detail) {
  if (!activity.event) return [];

  const relatedNodeIds = new Set(activity.event.relatedEntityIds);
  if (relatedNodeIds.size === 0) return [];

  const nodeById = new Map(detail.attackGraph.nodes.map((node) => [node.nodeId, node]));
  return detail.timeline.flatMap((event) => {
    if (event.id === activity.event.id) return [];
    const sharedEntityId = event.relatedEntityIds.find((entityId) => relatedNodeIds.has(entityId));
    if (!sharedEntityId) return [];
    const sharedEntity = nodeById.get(sharedEntityId);
    return [{
      event,
      sharedEntityLabel: sharedEntity?.displayLabel ?? sharedEntityId,
    }];
  });
}

function LatestSuspiciousActivity({ activities, detail, onOpenActivity }) {
  const hasCriticalEvent = activities.some((activity) => activity.event && severityRank(activity.severity) === severityRank('Critical'));

  return <section className="panel incident-activity-section" aria-labelledby="latest-activity-heading">
    <div className="section-head">
      <div>
        <h2 id="latest-activity-heading">Latest Suspicious Activity</h2>
        <p className="subtle">Evidence-backed activity for this incident, ordered by severity and then timestamp.</p>
      </div>
      <span className="demo-pill">{activities.length} RECORD{activities.length === 1 ? '' : 'S'}</span>
    </div>
    {!hasCriticalEvent && <p className="activity-priority-empty" role="status">
      No Critical-severity event record is linked to this incident. Showing the highest-priority available activity below.
    </p>}
    {activities.length > 0 ? (
      <ul className="incident-activity-list">
        {activities.map((activity) => {
          const entities = eventEntities(activity, detail);
          const incidentAssets = activity.event ? [] : detail.incident.affectedAssets;
          const techniques = activity.stage?.mitreTechniqueIds ?? [];
          return <li key={activity.key}>
            <button className="incident-activity-row" type="button" onClick={() => onOpenActivity(activity)} aria-label={`Open details for ${activity.title}`}>
              <span className="activity-row-heading">
                <span className="activity-title-group">
                  <span className="activity-record-id">{activity.eventId || `Alert ${activity.alertIds[0]} · event ID unavailable`}</span>
                  <strong>{activity.title}</strong>
                </span>
                <span className={`severity ${severityClass(activity.severity)}`}>{activity.severity}</span>
              </span>
              <span className="activity-row-fields">
                <time dateTime={activity.timestamp || undefined}>{formatTimestamp(activity.timestamp)}</time>
                <span>{activity.source || 'Source unavailable'}</span>
                <span>{activity.stage?.name || 'Stage unavailable'}{techniques.length > 0 ? ` · ${techniques.join(' / ')}` : ''}</span>
                {entities.length > 0
                  ? <span>{entities.map((entity) => entity.displayLabel).join(', ')}</span>
                  : incidentAssets.length > 0
                    ? <span>Incident asset: {incidentAssets.join(', ')} · event-specific entity unavailable</span>
                    : <span>Related entity unavailable</span>}
              </span>
              <span className="activity-explanation">{activity.explanation || 'No detection explanation is available in the source record.'}</span>
            </button>
          </li>;
        })}
      </ul>
    ) : <p className="activity-no-records" role="status">No linked event or alert activity is available for this incident.</p>}
  </section>;
}

function IncidentEventDetailModal({ activity, detail, onClose, onSelectRelatedEvent }) {
  const dialogRef = useRef(null);
  const relatedEvents = getRelatedEvents(activity, detail);
  const entities = eventEntities(activity, detail);
  const incidentAssets = detail.incident.affectedAssets;
  const stage = activity.stage;
  const explanation = activity.event?.whyFlagged || activity.alerts[0]?.description;

  useModalA11y({ dialogRef, onClose });

  const linkedAlertIds = activity.alertIds.length > 0 ? activity.alertIds.join(', ') : 'Unavailable';

  return <div className="modal-backdrop event-detail-backdrop" onClick={onClose}>
    <section
      className="panel alert-modal event-detail-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="event-detail-modal-title"
      aria-describedby="event-detail-modal-description"
      tabIndex="-1"
      ref={dialogRef}
      onClick={(event) => event.stopPropagation()}
    >
      <header className="alert-modal-header">
        <div>
          <div className="eyebrow">{activity.eventId || `ALERT ${activity.alertIds[0]} · EVENT RECORD UNAVAILABLE`}</div>
          <h2 id="event-detail-modal-title">{activity.title}</h2>
        </div>
        <button className="close-btn" type="button" aria-label="Close event details" onClick={onClose}>×</button>
      </header>

      <div className="alert-modal-summary event-modal-summary">
        <div><span className="eyebrow">EVENT ID</span><strong>{activity.eventId || 'Unavailable'}</strong></div>
        <div><span className="eyebrow">SEVERITY</span><span className={`severity ${severityClass(activity.severity)}`}>{activity.severity}</span></div>
        <div><span className="eyebrow">SOURCE</span><strong>{activity.source || 'Unavailable'}</strong></div>
        <div><span className="eyebrow">TIMESTAMP</span><strong>{formatTimestamp(activity.timestamp)}</strong></div>
      </div>

      <dl className="alert-modal-facts event-modal-facts">
        <div><dt>Attack stage / tactic</dt><dd>{stage?.name || 'Unavailable'}</dd></div>
        <div><dt>MITRE technique</dt><dd>{stage?.mitreTechniqueIds?.join(' / ') || 'Unavailable'}</dd></div>
        <div><dt>Related incident</dt><dd>{detail.incident.id}</dd></div>
        <div><dt>Related alert</dt><dd>{linkedAlertIds}</dd></div>
      </dl>

      <section className="alert-detail-section event-observed-section">
        <div className="alert-detail-heading"><h3>Observed evidence</h3><span>Fields present in source data</span></div>
        <div className="event-what-happened">
          <h4>What happened?</h4>
          <p id="event-detail-modal-description" className="alert-explanation">
          {activity.event
            ? activity.event.description || 'Event description unavailable.'
            : 'No separate event record is linked. The alert title and description are the only available activity summary.'}
          </p>
        </div>
        <dl className="alert-evidence-list event-evidence-grid">
          <div><dt>Event ID</dt><dd>{activity.eventId || 'Unavailable — no event record linked'}</dd></div>
          <div><dt>Linked alert ID</dt><dd>{linkedAlertIds}</dd></div>
          <div><dt>Timestamp</dt><dd>{activity.timestamp ? formatTimestamp(activity.timestamp) : 'Unavailable'}</dd></div>
          <div><dt>Source</dt><dd>{activity.source || 'Unavailable'}</dd></div>
          <div><dt>Severity</dt><dd>{activity.severity || 'Unavailable'}</dd></div>
          <div><dt>Event score</dt><dd>{activity.log?.score ?? 'Unavailable'}</dd></div>
          {activity.alerts[0]?.risk != null && <div><dt>Linked alert risk</dt><dd>{activity.alerts[0].risk} / 100</dd></div>}
          <div><dt>Related incident</dt><dd>{detail.incident.id}</dd></div>
        </dl>
      </section>

      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Why was it flagged?</h3><span>Detection interpretation</span></div>
        <p className="alert-explanation">{explanation || 'No detection explanation is available in the source record.'}</p>
      </section>

      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Affected entities</h3><span>Only evidence-linked entities</span></div>
        {entities.length > 0
          ? <ul className="event-entity-list">{entities.map((entity) => <li key={entity.nodeId}>{entity.displayLabel}<span>{entity.entityType}</span></li>)}</ul>
          : <p className="alert-explanation">Event-specific entities are unavailable. {incidentAssets.length > 0 && `Incident-level asset: ${incidentAssets.join(', ')}; the activity record does not identify a specific account, device, or server.`}</p>}
      </section>

      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Related events</h3><span>Linked by recorded shared entity</span></div>
        {relatedEvents.length > 0
          ? <ul className="event-related-list">{relatedEvents.map(({ event, sharedEntityLabel }) => (
            <li key={event.id}>
              <button type="button" onClick={() => { onSelectRelatedEvent(event.id); dialogRef.current?.focus(); }}>
                <span><time dateTime={event.timestamp}>{formatTimestamp(event.timestamp)}</time><strong>{event.title}</strong></span>
                <small>{event.id} · Shared entity: {sharedEntityLabel}</small>
              </button>
            </li>
          ))}</ul>
          : <p className="alert-explanation">No related event links are supported by the available evidence.</p>}
      </section>

      <section className="alert-detail-section event-unavailable-section">
        <div className="alert-detail-heading"><h3>Information unavailable</h3><span>Not inferred</span></div>
        <ul>
          {!activity.event && <li>No separate event record or Event ID is linked to this alert.</li>}
          {entities.length === 0 && <li>The activity does not identify a specific account, device, or server.</li>}
          {activity.log?.score === null || activity.log?.score === undefined ? <li>An event-level score is unavailable.</li> : null}
          <li>Underlying raw telemetry or payload is not included in the source record.</li>
        </ul>
      </section>

      <footer className="alert-modal-footer">
        <button className="button-secondary" type="button" onClick={onClose}>Close</button>
      </footer>
    </section>
  </div>;
}

function StageChain({ stages, selectedStageId, onSelect }) {
  return <section className="panel incident-detail-section">
    <div className="section-head">
      <div><h2>Attack chain</h2><p className="subtle">Select a stage to highlight its linked timeline evidence and graph nodes.</p></div>
      <span className="demo-pill">{stages.length} STAGES</span>
    </div>
    <div className="incident-stage-grid">
      {stages.map((stage) => (
        <button
          className={`incident-stage-card ${selectedStageId === stage.id ? 'selected' : ''}`}
          type="button"
          key={stage.id}
          aria-pressed={selectedStageId === stage.id}
          onClick={() => onSelect(stage.id)}
        >
          <span className="incident-stage-top"><span>{stage.id}</span><span className={`incident-stage-status ${statusClass(stage.status)}`}>{stage.status}</span></span>
          <strong>{stage.name}</strong>
          <span className="incident-stage-techniques">{stage.mitreTechniqueIds.join(' / ')}</span>
          <span className="incident-stage-time">{formatTimestamp(stage.timestamp)}</span>
          {stage.explanation && <span className="incident-stage-explanation">{stage.explanation}</span>}
          {stage.relatedAlertIds.length > 0 && <span className="incident-stage-links">{stage.relatedAlertIds.length} linked alert{stage.relatedAlertIds.length === 1 ? '' : 's'}</span>}
          {stage.relatedEventIds.length > 0 && <span className="incident-stage-links">{stage.relatedEventIds.length} linked event{stage.relatedEventIds.length === 1 ? '' : 's'}</span>}
        </button>
      ))}
    </div>
    {stages.some((stage) => stage.warnings.length > 0) && (
      <ul className="incident-data-warnings" aria-label="Incident data warnings">
        {stages.flatMap((stage) => stage.warnings.map((warning) => <li key={`${stage.id}-${warning}`}>{stage.name}: {warning}</li>))}
      </ul>
    )}
  </section>;
}

function AttackGraph({ graph, timeline, selectedStageId, selectedEventId }) {
  const nodeWidth = 188;
  const nodeHeight = 72;
  const horizontalGap = 80;
  const verticalGap = 58;
  const edgeLabelOffsetStep = 68;
  const preferredTypes = ['IP', 'USER', 'HOST'];
  const nodeTypes = [...new Set(graph.nodes.map((node) => String(node.entityType).toUpperCase()))];
  const orderedTypes = [
    ...preferredTypes.filter((type) => nodeTypes.includes(type)),
    ...nodeTypes.filter((type) => !preferredTypes.includes(type)),
  ];
  const typeColumn = new Map(orderedTypes.map((type, index) => [type, index]));
  const typeCounts = new Map(orderedTypes.map((type) => [
    type,
    graph.nodes.filter((node) => String(node.entityType).toUpperCase() === type).length,
  ]));
  const userLaneStart = Math.max(0, ...orderedTypes
    .filter((type) => type !== 'USER')
    .map((type) => typeCounts.get(type)));
  const typeRows = new Map();
  const positionById = new Map(graph.nodes.map((node) => {
    const type = String(node.entityType).toUpperCase();
    const row = typeRows.get(type) ?? 0;
    typeRows.set(type, row + 1);
    const laneRow = row + (type === 'USER' ? userLaneStart : 0);
    return [node.nodeId, {
      x: 24 + typeColumn.get(type) * (nodeWidth + horizontalGap),
      y: 24 + laneRow * (nodeHeight + verticalGap),
    }];
  }));
  const columns = Math.max(1, orderedTypes.length);
  const rows = Math.max(1, ...[...positionById.values()]
    .map((position) => Math.round((position.y - 24) / (nodeHeight + verticalGap)) + 1));
  const width = columns * nodeWidth + (columns - 1) * horizontalGap + 48;
  const height = rows * nodeHeight + (rows - 1) * verticalGap + 48;
  const edgesByPair = new Map();
  graph.edges.forEach((edge) => {
    const pair = `${edge.sourceNodeId}\u0000${edge.targetNodeId}`;
    edgesByPair.set(pair, [...(edgesByPair.get(pair) ?? []), edge]);
  });
  const edgeOffsets = new Map();
  edgesByPair.forEach((edges) => {
    edges.forEach((edge, index) => {
      edgeOffsets.set(edge.edgeId, (index - (edges.length - 1) / 2) * edgeLabelOffsetStep);
    });
  });
  const eventById = new Map(timeline.map((event) => [event.id, event]));
  const selectedEvent = timeline.find((event) => event.id === selectedEventId);
  const selectedAlertIds = new Set(selectedEvent?.relatedAlertIds ?? []);
  const hasSelection = Boolean(selectedStageId || selectedEventId);
  const arrowId = `incident-graph-arrow-${graph.nodes[0]?.nodeId.replace(/[^a-zA-Z0-9_-]/g, '-') || 'empty'}`;

  return <section className="panel incident-detail-section">
    <div className="section-head">
      <div><h2>Attack path graph</h2><p className="subtle">Only relationships supported by the available evidence are drawn.</p></div>
      <span className={`graph-availability ${graph.relationshipStatus}`}>{graph.relationshipStatus === 'unavailable' ? 'Relationships unavailable' : graph.relationshipStatus === 'available' ? 'Recorded relationships' : 'Partial relationships'}</span>
    </div>
    {graph.nodes.length > 0 ? (
      <div className="incident-graph-scroll">
        <svg
          className="incident-graph-svg"
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`Attack path graph with ${graph.nodes.length} entities and ${graph.edges.length} supported relationships`}
        >
          <defs>
            <marker id={arrowId} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
              <path d="M0,0 L8,4 L0,8 Z" />
            </marker>
          </defs>
          {graph.edges.map((edge) => {
            const source = positionById.get(edge.sourceNodeId);
            const target = positionById.get(edge.targetNodeId);
            if (!source || !target) return null;
            const sourceCenter = { x: source.x + nodeWidth / 2, y: source.y + nodeHeight / 2 };
            const targetCenter = { x: target.x + nodeWidth / 2, y: target.y + nodeHeight / 2 };
            const { x: x1, y: y1 } = rectEdgePoint(sourceCenter, targetCenter, nodeWidth, nodeHeight);
            const { x: x2, y: y2 } = rectEdgePoint(targetCenter, sourceCenter, nodeWidth, nodeHeight);
            const dx = x2 - x1;
            const dy = y2 - y1;
            const length = Math.hypot(dx, dy) || 1;
            const offset = edgeOffsets.get(edge.edgeId) ?? 0;
            const controlX = (x1 + x2) / 2 - (dy / length) * offset;
            const controlY = (y1 + y2) / 2 + (dx / length) * offset;
            const labelX = (x1 + 2 * controlX + x2) / 4 - 14;
            const labelY = (y1 + 2 * controlY + y2) / 4 - 7;
            const relatedStageId = edge.stageId ?? eventById.get(edge.relatedEventId)?.stageId;
            const relatedToSelectedEvent = selectedEvent
              && (edge.relatedEventId === selectedEventId || selectedAlertIds.has(edge.relatedAlertId));
            const highlighted = selectedEventId
              ? relatedToSelectedEvent
              : selectedStageId && relatedStageId === selectedStageId;
            return (
              <g className={`incident-graph-edge ${highlighted ? 'highlighted' : ''} ${hasSelection && !highlighted ? 'dimmed' : ''}`} key={edge.edgeId}>
                <path d={`M ${x1} ${y1} Q ${controlX} ${controlY} ${x2} ${y2}`} markerEnd={`url(#${arrowId})`} />
                <text x={labelX} y={labelY} textAnchor="middle">{edge.relationshipLabel}</text>
              </g>
            );
          })}
          {graph.nodes.map((node) => {
            const position = positionById.get(node.nodeId);
            const relatedToSelectedEvent = Boolean(selectedEvent
              && (selectedEvent.relatedEntityIds.includes(node.nodeId)
                || node.relatedAlertIds.some((alertId) => selectedAlertIds.has(alertId))));
            const relatedToSelectedStage = selectedStageId && node.relatedStageIds.includes(selectedStageId);
            const highlighted = Boolean(relatedToSelectedEvent || relatedToSelectedStage);
            return (
              <g
                className={`incident-graph-node ${highlighted ? 'highlighted' : ''} ${hasSelection && !highlighted ? 'dimmed' : ''}`}
                key={node.nodeId}
              >
                <title>{`${node.displayLabel} · ${node.entityType}`}</title>
                <rect x={position.x} y={position.y} width={nodeWidth} height={nodeHeight} rx="12" />
                <text className="incident-graph-label" x={position.x + nodeWidth / 2} y={position.y + 30} textAnchor="middle">{node.displayLabel}</text>
                <text className="incident-graph-type" x={position.x + nodeWidth / 2} y={position.y + 51} textAnchor="middle">{node.entityType}</text>
              </g>
            );
          })}
        </svg>
      </div>
    ) : <p className="subtle">No entity nodes are available in the incident record.</p>}
    {graph.edges.length > 0 && (
      <ul className="incident-graph-relationships">
        {graph.edges.map((edge) => {
          const source = graph.nodes.find((node) => node.nodeId === edge.sourceNodeId);
          const target = graph.nodes.find((node) => node.nodeId === edge.targetNodeId);
          return <li key={edge.edgeId}>{source?.displayLabel} <span>{edge.relationshipLabel}</span> {target?.displayLabel} <small>{edge.relatedAlertId ?? 'Alert link unavailable'} · {edge.stage ?? 'Stage unavailable'} · {formatTimestamp(edge.timestamp)}</small></li>;
        })}
      </ul>
    )}
    {graph.unavailableRelationships.length > 0 && (
      <p className="graph-unavailable-note">
        Source/target relationships are unavailable for {graph.unavailableRelationships.length} event{graph.unavailableRelationships.length === 1 ? '' : 's'} because the available evidence does not identify both endpoints.
      </p>
    )}
  </section>;
}

function IncidentTimeline({ detail, graph, selectedStageId, selectedEventId, onSelectEvent, onSelectStage }) {
  const [stageFilterState, setStageFilter] = useState('All');
  const stageFilter = stageFilterState === 'All' || selectedStageId === stageFilterState ? stageFilterState : 'All';
  const [severityFilter, setSeverityFilter] = useState('All');
  const [expandedEventIds, setExpandedEventIds] = useState(() => new Set());
  const nodeById = new Map(graph.nodes.map((node) => [node.nodeId, node]));
  const stagesById = new Map(detail.stages.map((stage) => [stage.id, stage]));
  const severities = [...new Set(detail.timeline.map((event) => event.severity).filter(Boolean))].sort();
  const filteredEvents = useMemo(() => detail.timeline.filter((event) => (
    (stageFilter === 'All' || event.stageId === stageFilter)
    && (severityFilter === 'All' || event.severity === severityFilter)
  )), [detail.timeline, severityFilter, stageFilter]);

  const toggleExpanded = (eventId) => {
    setExpandedEventIds((current) => {
      const next = new Set(current);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
      return next;
    });
  };
  const changeStageFilter = (stageId) => {
    setStageFilter(stageId);
    onSelectStage(stageId === 'All' ? null : stageId);
  };
  const resetFilters = () => {
    setStageFilter('All');
    setSeverityFilter('All');
    onSelectStage(null);
    onSelectEvent(null);
  };

  return <section className="panel incident-detail-section">
    <div className="section-head">
      <div><h2>Investigation timeline</h2><p className="subtle">Chronological records linked to this incident; separate event links are shown only when supplied.</p></div>
      <div className="incident-timeline-controls">
        <label><span>Stage</span><select aria-label="Filter timeline by stage" value={stageFilter} onChange={(event) => changeStageFilter(event.target.value)}>
          <option value="All">All stages</option>
          {detail.stages.map((stage) => <option value={stage.id} key={stage.id}>{stage.name}</option>)}
        </select></label>
        <label><span>Severity</span><select aria-label="Filter timeline by severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
          <option value="All">All severities</option>
          {severities.map((severity) => <option value={severity} key={severity}>{severity}</option>)}
        </select></label>
        <button className="button-secondary" type="button" onClick={resetFilters}>Reset filters</button>
      </div>
    </div>
    {filteredEvents.length > 0 ? (
      <ol className="incident-timeline-list">
        {filteredEvents.map((event) => {
          const stage = stagesById.get(event.stageId);
          const isExpanded = expandedEventIds.has(event.id);
          const isSelected = selectedEventId === event.id;
          const isStageRelated = selectedStageId && event.stageId === selectedStageId;
          const isDimmed = Boolean(selectedStageId && !isStageRelated && !isSelected);
          const relatedEntities = event.relatedEntityIds.map((entityId) => nodeById.get(entityId)).filter(Boolean);
          return (
            <li className={`incident-event ${isSelected ? 'selected' : ''} ${isStageRelated ? 'stage-related' : ''} ${isDimmed ? 'dimmed' : ''}`} key={event.id}>
              <span className="incident-event-marker" aria-hidden="true" />
              <div className="incident-event-card">
                <div className="incident-event-heading">
                  <button
                    className="incident-event-select"
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => {
                      onSelectEvent(event.id);
                    }}
                  >
                    <time dateTime={event.timestamp}>{formatTimestamp(event.timestamp)}</time>
                    <strong>{event.title}</strong>
                  </button>
                  <button
                    className="incident-event-expand"
                    type="button"
                    aria-expanded={isExpanded}
                    aria-controls={`event-details-${event.id}`}
                    onClick={() => toggleExpanded(event.id)}
                  >{isExpanded ? 'Hide details' : 'Details'}</button>
                </div>
                <div className="incident-event-meta">
                  <span>{event.source ?? 'Source unavailable'}</span>
                  <span className={`severity ${severityClass(event.severity)}`}>{event.severity ?? 'Severity unavailable'}</span>
                  {stage ? <button className="incident-event-stage" type="button" onClick={() => onSelectStage(stage.id)}>{stage.name}</button> : <span>Stage unavailable</span>}
                </div>
                {isExpanded && (
                  <div className="incident-event-details" id={`event-details-${event.id}`}>
                    <p><b>Description</b>{event.description || 'Description unavailable in the source record.'}</p>
                    <p><b>Why flagged</b>{event.whyFlagged || 'No linked alert explanation is available in the source record.'}</p>
                    <div className="incident-event-entities"><b>Related entities</b>
                      {relatedEntities.length > 0
                        ? <ul>{relatedEntities.map((entity) => <li key={entity.nodeId}>{entity.displayLabel} · {entity.entityType}</li>)}</ul>
                        : <span>No related entity IDs are provided by the source record.</span>}
                    </div>
                  </div>
                )}
              </div>
            </li>
          );
        })}
      </ol>
    ) : <p className="subtle incident-empty-timeline">No events match these filters.</p>}
  </section>;
}

function RiskAndActions({ detail }) {
  const actions = Array.isArray(detail.actions) ? detail.actions : [];
  const anomalyReasons = Array.isArray(detail.risk.anomalyReasons) ? detail.risk.anomalyReasons : [];
  const anomalySource = detail.risk.anomalySource === 'ML'
    ? 'Python ML service'
    : detail.risk.anomalySource === 'FALLBACK'
      ? 'Built-in fallback scorer (not ML-generated)'
      : detail.risk.anomalySource === 'NONE'
        ? 'No anomaly score produced'
        : detail.risk.anomalySource || 'Unavailable';

  return <div className="incident-lower-grid">
    <section className="panel incident-detail-section">
      <div className="section-head"><div><h2>Risk score breakdown</h2><p className="subtle">Documented model; current incident score remains unchanged.</p></div></div>
      <p className="risk-formula">{detail.risk.formula}</p>
      <dl className="risk-input-list">
        {[
          ['Severity weight', detail.risk.inputs.severityWeight],
          ['Anomaly score', detail.risk.inputs.anomalyScore],
          ['Anomaly factor', detail.risk.inputs.anomalyFactor],
          ['Asset criticality', detail.risk.inputs.assetCriticality],
          ['Stage multiplier', detail.risk.inputs.stageMultiplier],
        ].map(([label, input]) => (
          <div key={label}><dt>{label}</dt><dd><span>{input.value ?? 'Unavailable'}</span>
            {label === 'Severity weight' && input.value === null && input.sourceValue && <small>Source severity: {input.sourceValue}; numeric weight not supplied.</small>}
            {label === 'Anomaly score' && detail.risk.neutralAnomalyInput != null && <small>Neutral risk input {detail.risk.neutralAnomalyInput}; not an anomaly score.</small>}
          </dd></div>
        ))}
      </dl>
      <p className="risk-score-note">{detail.risk.computedScore === null || detail.risk.computedScore === undefined
        ? <>Weighted contributions unavailable. Reported incident score: <strong>{detail.risk.score ?? 'Unavailable'}{detail.risk.score == null ? '' : '/100'}</strong>; no formula recalculation was performed.</>
        : <>Reported score: <strong>{detail.risk.score ?? 'Unavailable'}{detail.risk.score == null ? '' : '/100'}</strong>; recalculated from the supplied inputs: <strong>{detail.risk.computedScore}/100</strong>.</>}</p>
      <p className="risk-score-note">Anomaly score source: <strong>{anomalySource}</strong></p>
      {detail.risk.neutralAnomalyInput !== null && detail.risk.neutralAnomalyInput !== undefined
        && <p className="risk-score-note">Neutral risk input used because no anomaly score was produced: <strong>{detail.risk.neutralAnomalyInput}</strong>. This is not an ML score.</p>}
      {anomalyReasons.length > 0 && <p className="risk-score-note">Scoring explanations: <strong>{anomalyReasons.join('; ')}</strong></p>}
    </section>
    <section className="panel incident-detail-section">
      <div className="section-head"><div><h2>Backend recommendations</h2><p className="subtle">Action items returned by the Spring Boot incident API.</p></div></div>
      {actions.length > 0 ? (
        <ul className="incident-recommendation-list">
          {actions.map((action) => <li key={action.id}>
            <span className="recommendation-priority">{action.severity ?? 'Priority unavailable'}</span>
            <div><strong>{action.text}</strong><small>{action.status ?? 'Status unavailable'}{action.approvedAt ? ` · approved ${formatTimestamp(action.approvedAt)}` : ''}</small></div>
          </li>)}
        </ul>
      ) : <p className="subtle">{detail.actions === null ? 'Backend recommendations were not included in this response.' : 'No backend recommendations are available for this incident.'}</p>}
      <p className="recommendation-note">Recommendations are returned by the backend. No action is executed from this page.</p>
    </section>
  </div>;
}

export default function IncidentDetailPage({ detail, alerts = [], logs = [], onReturn }) {
  const [selectedStageId, setSelectedStageId] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState(null);
  const [selectedActivityKey, setSelectedActivityKey] = useState(null);
  const activities = useMemo(() => buildActivities(detail, alerts, logs), [alerts, detail, logs]);
  const closeEventDetails = useCallback(() => setSelectedActivityKey(null), []);

  if (!detail) {
    return <section className="panel page-placeholder"><h2>Incident unavailable</h2><p className="subtle">No incident is selected for the active run.</p><button className="button-secondary" type="button" onClick={onReturn}>Return to overview</button></section>;
  }

  const handleStageSelect = (stageId) => {
    setSelectedEventId(null);
    setSelectedStageId((current) => current === stageId ? null : stageId);
  };
  const handleTimelineStageSelect = (stageId) => {
    setSelectedEventId(null);
    setSelectedStageId(stageId);
  };
  const handleEventSelect = (eventId) => {
    setSelectedEventId(eventId);
    const event = detail.timeline.find((item) => item.id === eventId);
    setSelectedStageId(event?.stageId ?? null);
  };
  const handleOpenActivity = (activity) => {
    setSelectedActivityKey(activity.key);
    if (activity.event) {
      handleEventSelect(activity.event.id);
    } else {
      setSelectedEventId(null);
      setSelectedStageId(activity.stage?.id ?? null);
    }
  };
  const handleRelatedEventSelect = (eventId) => {
    const relatedActivity = activities.find((activity) => activity.eventId === eventId);
    if (!relatedActivity) return;
    handleEventSelect(eventId);
    setSelectedActivityKey(relatedActivity.key);
  };
  const selectedActivity = activities.find((activity) => activity.key === selectedActivityKey);

  return <section className="incident-detail-page">
    <div className="incident-detail-toolbar">
      <div><span className="eyebrow">INCIDENT WORKSPACE · {detail.run.label}</span><p className="subtle">Review evidence and relationships from the selected data source.</p></div>
      <button className="button-secondary" type="button" onClick={onReturn}>← Return to overview</button>
    </div>
    {detail.dataWarnings.map((warning) => <p className="incident-data-warning-banner" key={warning}>{warning}</p>)}
    <IncidentSummary detail={detail}/>
    <LatestSuspiciousActivity activities={activities} detail={detail} onOpenActivity={handleOpenActivity}/>
    <StageChain stages={detail.stages} selectedStageId={selectedStageId} onSelect={handleStageSelect}/>
    <AttackGraph graph={detail.attackGraph} timeline={detail.timeline} selectedStageId={selectedStageId} selectedEventId={selectedEventId}/>
    <IncidentTimeline
      detail={detail}
      graph={detail.attackGraph}
      selectedStageId={selectedStageId}
      selectedEventId={selectedEventId}
      onSelectEvent={handleEventSelect}
      onSelectStage={handleTimelineStageSelect}
    />
    <RiskAndActions detail={detail}/>
    <AnalystNotes key={`${detail.run.id}-${detail.incident.id}`} backendNotes={detail.analystNotes}/>
    {selectedActivity && <IncidentEventDetailModal
      activity={selectedActivity}
      detail={detail}
      onClose={closeEventDetails}
      onSelectRelatedEvent={handleRelatedEventSelect}
    />}
  </section>;
}

function AnalystNotes({ backendNotes }) {
  const [draft, setDraft] = useState('');
  return <section className="panel incident-detail-section analyst-notes">
    <div className="section-head"><div><h2>Analyst notes</h2><p className="subtle">Persisted notes returned by the incident API.</p></div></div>
    <p>{backendNotes?.trim() || 'No backend analyst notes are recorded for this incident.'}</p>
    <label htmlFor="analyst-notes-input">Private local draft</label>
    <textarea id="analyst-notes-input" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Add a private working note for this page session." rows="5"/>
    <p className="analyst-notes-disclaimer">The draft remains in page memory only and is not sent to the backend.</p>
  </section>;
}
