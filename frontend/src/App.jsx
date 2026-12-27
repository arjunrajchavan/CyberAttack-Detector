import { useEffect, useMemo, useRef, useState } from 'react';
import './App.css';
import './AppShell.css';
import './CyberpunkTheme.css';
import {
  ApiError,
  getApiConfiguration,
  getIncidentBundle,
  getIncidents,
  getRuns,
  getRunSnapshot,
} from './api/client.js';
import ErrorBoundary from './components/ErrorBoundary.jsx';
import IncidentDetailPage from './components/IncidentDetailPage.jsx';
import IncidentHistoryPage from './components/IncidentHistoryPage.jsx';
import LogExplorerPage from './components/LogExplorerPage.jsx';
import ParticleTopology from './components/ParticleTopology.jsx';
import { useModalA11y } from './hooks/useModalA11y.js';
import { clockTime, sevKey } from './lib/format.js';
import { argMax, clamp, percentOf, scaleLinear, toFiniteNumber } from './lib/math.js';
import { buildOverview, getAlertDetails } from './lib/overview.js';
import { buildSearchText, matchesQuery } from './lib/search.js';

const THEME_STORAGE_KEY = 'sentinel-soc-theme';
const BRIGHTNESS_STORAGE_KEY = 'sentinel-soc-brightness';
const BRIGHTNESS_LEVELS = ['Soft', 'Balanced', 'Light', 'Bright'];
const STAGE_SYMBOLS = ['↗', '◎', '⌁', '⬆', '⇄', '⌕', '⇧'];
const BASE_INCIDENT_STATUSES = ['Investigating', 'Open', 'Contained', 'Resolved'];
const EMPTY_RUN = { runId: null, status: 'idle', error: null, stats: null, alerts: [], incidents: [], eventsPage: null, riskSamples: [], primaryDetail: null, primaryError: null };
const DISPLAYED_DATA_ENDPOINTS = ['runs', 'stats', 'alerts', 'incidents', 'events', 'incident', 'graph', 'riskSamples'];

export function getDataModeLabel(mockEndpoints = []) {
  const mocked = new Set(mockEndpoints);
  const mockEndpointCount = DISPLAYED_DATA_ENDPOINTS.filter((endpoint) => mocked.has(endpoint)).length;
  return mockEndpointCount === DISPLAYED_DATA_ENDPOINTS.length
    ? 'DEMO DATA'
    : mockEndpointCount === 0 ? 'API DATA' : 'MIXED DATA';
}

function readStoredTheme() {
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === 'Cyberpunk' ? 'Cyberpunk' : 'Glass';
  } catch {
    return 'Glass';
  }
}

function readStoredBrightness() {
  try {
    const stored = window.localStorage.getItem(BRIGHTNESS_STORAGE_KEY);
    return BRIGHTNESS_LEVELS.includes(stored) ? stored : 'Balanced';
  } catch {
    return 'Balanced';
  }
}

function riskLabel(value) {
  const n = toFiniteNumber(value);
  if (n === null) return 'Unavailable';
  return n >= 90 ? 'Critical' : n >= 75 ? 'High' : n >= 50 ? 'Medium' : 'Low';
}
function formatAlertSeverity(severity) {
  const normalized = sevKey(severity);
  return ['critical', 'high', 'medium', 'low'].includes(normalized)
    ? `${normalized[0].toUpperCase()}${normalized.slice(1)}`
    : 'Unspecified';
}
function errorMessage(error) {
  const status = error?.status ? ` (HTTP ${error.status})` : '';
  return `${error instanceof Error ? error.message : String(error)}${status}`;
}

function Icon({ name }) {
  const paths = {
    shield: <><path d="M12 3 20 6v5c0 5-3.4 8.2-8 10-4.6-1.8-8-5-8-10V6z"/><path d="m8.5 12 2.2 2.2 4.8-5"/></>,
    bell: <><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></>,
    search: <><circle cx="11" cy="11" r="6"/><path d="m16 16 4 4"/></>,
    activity: <path d="M3 12h4l3-8 4 16 3-8h4"/>,
    filter: <><path d="M4 5h16M7 12h10m-7 7h4"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="m19.4 15 .1.1 1.2 2-2 2-2-1.2-.2-.1a7 7 0 0 1-2 .8l-.5 2.3h-3l-.5-2.3a7 7 0 0 1-2-.8l-.2.1-2 1.2-2-2 1.2-2 .1-.1a7 7 0 0 1-.8-2L2.5 12v-3l2.3-.5a7 7 0 0 1 .8-2l-.1-.2-1.2-2 2-2 2 1.2.2.1a7 7 0 0 1 2-.8L11 0h3l.5 2.3a7 7 0 0 1 2 .8l.2-.1 2-1.2 2 2-1.2 2-.1.2a7 7 0 0 1 .8 2l2.3.5v3l-2.3.5a7 7 0 0 1-.8 2Z" transform="translate(0 1) scale(.88)"/></>,
  };
  return <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>;
}

function RiskTimeline({ samples, peakRisk, mockSamples }) {
  const series = samples
    .map((sample, index) => ({ ...sample, value: toFiniteNumber(sample.riskScore), index }))
    .filter((sample) => sample.value !== null);
  const timestampEpoch = (sample) => {
    const epoch = Date.parse(String(sample.observedAt ?? ''));
    return Number.isFinite(epoch) ? epoch : null;
  };
  const hasCompleteTimestamps = series.every((sample) => timestampEpoch(sample) !== null);
  if (hasCompleteTimestamps) {
    series.sort((left, right) => timestampEpoch(left) - timestampEpoch(right) || left.index - right.index);
  }
  const epochs = series.map(timestampEpoch);
  const datedEpochs = epochs.filter(Number.isFinite);
  const minTime = datedEpochs.length ? Math.min(...datedEpochs) : null;
  const maxTime = datedEpochs.length ? Math.max(...datedEpochs) : null;
  const hasTimeScale = hasCompleteTimestamps && series.length > 1 && maxTime > minTime;
  const xAt = (sample, index) => {
    if (hasTimeScale) {
      return scaleLinear(epochs[index], [minTime, maxTime], [20, 620]);
    }
    if (series.length === 1) return 320;
    return scaleLinear(index, [0, Math.max(series.length - 1, 1)], [20, 620]);
  };
  const yAt = (value) => 120 - value * 0.92;
  const coordinates = series.map((sample, index) => ({ x: xAt(sample, index), y: yAt(sample.value) }));
  const linePath = coordinates.length < 2 ? null : coordinates.slice(1).reduce((path, point, index) => {
    const previous = coordinates[index];
    if (coordinates.length === 2) return `${path} L ${point.x} ${point.y}`;
    const before = coordinates[Math.max(index - 1, 0)];
    const after = coordinates[Math.min(index + 2, coordinates.length - 1)];
    const firstControl = {
      x: previous.x + (point.x - before.x) / 6,
      y: previous.y + (point.y - before.y) / 6,
    };
    const secondControl = {
      x: point.x - (after.x - previous.x) / 6,
      y: point.y - (after.y - previous.y) / 6,
    };
    return `${path} C ${firstControl.x} ${firstControl.y}, ${secondControl.x} ${secondControl.y}, ${point.x} ${point.y}`;
  }, `M ${coordinates[0].x} ${coordinates[0].y}`);
  const peakIndex = argMax(series.map((sample) => sample.value));
  const peakSample = series[peakIndex];
  const sampleLabel = (sample) => timestampEpoch(sample) !== null
    ? sample.observedAt
    : (mockSamples ? `Mock sample ${sample.index + 1}` : 'Timestamp unavailable');
  const axisLabel = (sample) => {
    if (!sample) return 'Unavailable';
    if (timestampEpoch(sample) === null) return mockSamples ? `Mock sample ${sample.index + 1}` : 'Timestamp unavailable';
    const time = new Date(sample.observedAt);
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      timeZone: 'UTC',
    }).format(time);
  };
  return <svg className="timeline" viewBox="0 0 640 142" role="img" aria-label="Run-level incident risk samples by observation time">
    {[25, 55, 85, 115].map(y => <line key={y} x1="20" x2="620" y1={y} y2={y} className="grid-line"/>)}
    {linePath && <path d={linePath} className="chart-line"/>}
    {series.map((sample, index) => <circle
      key={`${sample.observedAt ?? 'mock'}-${sample.index}`}
      cx={xAt(sample, index)}
      cy={yAt(sample.value)}
      r={index === peakIndex ? '4.5' : '3'}
      className="chart-point"
    ><title>{`${sampleLabel(sample)} · incident risk ${sample.value}/100 · anomaly source ${sample.anomalySource ?? 'Unavailable'} · ${sample.incidentCount ?? 'Unavailable'} incidents`}</title></circle>)}
    {peakSample && <text x="620" y="17" textAnchor="end" className="chart-value">{peakRisk} peak</text>}
    {series.length === 1
      ? <text x="320" y="138" textAnchor="middle" className="axis-label">{axisLabel(series[0])}</text>
      : <><text x="20" y="138" className="axis-label">{axisLabel(series[0])}</text><text x="620" y="138" textAnchor="end" className="axis-label">{axisLabel(series[series.length - 1])}</text></>}
  </svg>;
}

function AttackChain({ incident, stages, selected, onSelect }) {
  const observedStages = stages.filter((stage) => stage.status === 'Observed').length;
  const stageStep = 1200 / stages.length;
  const current = stages[clamp(selected, 0, stages.length - 1)];
  const stageWord = stages.length === 7 ? 'Seven' : String(stages.length);
  const riskIsAvailable = toFiniteNumber(incident.riskScore) !== null;

  return <section className="panel chain-panel">
    <div className="section-head"><div><div className="eyebrow">{riskIsAvailable ? 'HIGHEST-RISK INCIDENT' : 'SELECTED INCIDENT · RISK UNAVAILABLE'} · {incident.id}</div><h2>Attack chain summary</h2><p className="subtle">{stageWord}-stage sequence for {String(incident.title ?? '').toLowerCase()}.</p></div><div className="chain-meta">Correlation confidence <b>{incident.correlationConfidence ?? 'Unavailable'}{incident.correlationConfidence == null ? '' : '%'}</b></div></div>
    <div className="chain-scroll"><div className="chain-track">
      <svg className="chain-connectors" viewBox="0 0 1200 74" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="flow" x1="0" x2="1"><stop stopColor="#858d98"/><stop offset="1" stopColor="#b1b8c1"/></linearGradient></defs>{stages.slice(0,-1).map((stage,i)=>{const start=stageStep*(i+.5)+18;const end=stageStep*(i+1.5)-18;return <g key={stage.id}><path d={`M ${start} 37 H ${end}`} stroke="url(#flow)" strokeWidth="2" fill="none"/><path d={`M ${end-8} 31 l8 6 -8 6`} stroke="#b1b8c1" strokeWidth="2" fill="none"/></g>;})}</svg>
      {stages.map((stage, i) => <button key={stage.id} className={`chain-node ${selected === i ? 'selected' : ''} ${stage.risk != null && stage.risk >= 90 ? 'danger' : ''}`} onClick={() => onSelect(i)}>
        <span className="node-top"><span>{stage.id}</span><span className="node-risk">{stage.risk ?? '—'}</span></span>
        <span className="node-symbol">{STAGE_SYMBOLS[i % STAGE_SYMBOLS.length]}</span>
        <strong>{stage.name}</strong><small>{stage.source ?? 'Unavailable'}</small><small className="host">{stage.host ?? 'Unavailable'}</small><small className="stage-status">{stage.status}</small>
      </button>)}
    </div></div>
    <div className="chain-detail"><div className="detail-index">{current.id}</div><div className="detail-copy"><b>{current.detail || 'No stage explanation was supplied.'}</b><span>{current.time} · {current.host ?? 'Unavailable'} · {current.source ?? 'Unavailable'}</span></div><span className={`severity ${riskLabel(current.risk).toLowerCase()}`}>{current.status}{current.risk != null ? ` · risk ${current.risk}` : ''}</span></div>
    <div className="chain-foot"><span>Observed stages</span><span>{observedStages} of {stages.length} reconstructed</span><span>{incident.riskScore ?? 'Unavailable'} risk score</span></div>
  </section>;
}

function AlertSeverityControl({ value, onChange }) {
  return <label className="overview-filter"><span>Severity</span><select aria-label="Filter alerts by severity" value={value} onChange={(event) => onChange(event.target.value)}><option value="All">All severities</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></label>;
}

function RiskyEntitiesPanel({ title, entities }) {
  return <section className="panel risky-entities-panel">
    <div className="section-head"><div><h2>{title}</h2><p className="subtle">Selected-run data · highest scores first.</p></div></div>
    <div className="entity-list">{entities.map((entity) => {
      const score = toFiniteNumber(entity.riskScore);
      const width = score === null ? 0 : clamp(score, 0, 100);
      const tone = score === null ? '' : riskLabel(score).toLowerCase();
      return <article className="entity-row" key={entity.id}>
        <div className="entity-row-top">
          <div className="entity-copy"><strong>{entity.name}</strong><span>{entity.type}</span>{entity.context && <small>{entity.context}</small>}</div>
          <div className="entity-risk"><strong>{entity.riskScore ?? '—'}</strong><span>risk</span></div>
        </div>
        <div className="entity-bar-track" aria-hidden="true">
          <span className={`entity-bar-fill ${tone}`} style={{ width: `${width}%` }}/>
        </div>
      </article>;
    })}
      {entities.length === 0 && <p className="empty-state">No matching entities in this run.</p>}
    </div>
  </section>;
}

function SeverityCountsPanel({ counts }) {
  return <section className="panel severity-counts-panel" aria-label="Alert counts by severity">
    <div className="section-head"><div><h2>Alert severity counts</h2><p className="subtle">All statuses · selected-run alerts</p></div></div>
    <div className="severity-count-grid">{['Critical', 'High', 'Medium', 'Low'].map((severity) => <div className={`severity-count severity-count-${severity.toLowerCase()}`} key={severity}>
      <span className={`severity ${severity.toLowerCase()}`}>{severity}</span><strong>{counts[severity] ?? 0}</strong>
    </div>)}</div>
  </section>;
}

function AlertsByRulePanel({ rules }) {
  const maxCount = rules.reduce((max, rule) => Math.max(max, toFiniteNumber(rule.count, 0)), 0);
  return <section className="panel alerts-by-rule-panel">
    <div className="section-head"><div><h2>Alerts by rule</h2><p className="subtle">Rule metadata · selected run</p></div></div>
    <div className="rule-list">{rules.map((rule) => {
      const count = toFiniteNumber(rule.count, 0);
      const width = maxCount > 0 ? Math.max(4, (count / maxCount) * 100) : 0;
      return <div className="rule-row" key={rule.ruleId || rule.ruleName}>
        <div className="rule-row-top">
          <div><strong>{rule.ruleName}</strong>{rule.ruleId && <small>{rule.ruleId}</small>}</div>
          <span>{rule.count}</span>
        </div>
        <div className="rule-bar-track" aria-hidden="true">
          <span className="rule-bar-fill" style={{ width: `${width}%` }}/>
        </div>
      </div>;
    })}
      {rules.length === 0 && <p className="empty-state">No rule counts are available for this run.</p>}
    </div>
  </section>;
}

function AlertTrendChart({ alerts }) {
  const series = alerts
    .map((alert, index) => ({
      ...alert,
      index,
      value: toFiniteNumber(alert.risk),
      epoch: Date.parse(String(alert.timestamp ?? '')),
    }))
    .filter((item) => item.value !== null && Number.isFinite(item.epoch))
    .sort((a, b) => a.epoch - b.epoch || a.index - b.index);

  if (series.length < 2) return null;

  const width = 640;
  const height = 160;
  const padL = 36;
  const padR = 20;
  const padT = 18;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const minT = series[0].epoch;
  const maxT = series[series.length - 1].epoch;
  const spanT = Math.max(1, maxT - minT);

  const xAt = (epoch) => padL + ((epoch - minT) / spanT) * plotW;
  const yAt = (val) => padT + plotH - (clamp(val, 0, 100) / 100) * plotH;

  const points = series.map((item) => ({ x: xAt(item.epoch), y: yAt(item.value), item }));
  const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

  const fmtTime = (epoch) => new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(new Date(epoch)) + ' UTC';

  const midEpoch = minT + spanT / 2;

  return <div className="alert-trend-chart" aria-label="Alert risk progression over event time">
    <div className="alert-stage-chart-head">
      <h3>Alert risk over time</h3>
      <span>{series.length} alerts · {fmtTime(minT)} – {fmtTime(maxT)}</span>
    </div>
    <svg className="alert-trend-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Line chart of alert risk scores across event timestamps">
      <defs>
        <linearGradient id="alertTrendFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#d3c4a8" stopOpacity="0.32" />
          <stop offset="100%" stopColor="#d3c4a8" stopOpacity="0.0" />
        </linearGradient>
      </defs>
      {[0, 25, 50, 75, 100].map((tick) => {
        const y = yAt(tick);
        return <g key={tick}>
          <line x1={padL} x2={width - padR} y1={y} y2={y} className="grid-line" />
          <text x={padL - 8} y={y + 3} textAnchor="end" className="axis-label">{tick}</text>
        </g>;
      })}
      <path d={areaPath} fill="url(#alertTrendFill)" />
      <path d={linePath} className="alert-trend-line" fill="none" />
      {points.map(({ x, y, item }) => {
        const tone = riskLabel(item.value).toLowerCase();
        return <circle key={item.id} cx={x} cy={y} r="4" className={`alert-trend-dot ${tone}`}>
          <title>{`${item.time} · ${item.title} (${item.stage ?? 'Stage unavailable'}) · Risk ${item.value}/100`}</title>
        </circle>;
      })}
      <text x={padL} y={height - 6} className="axis-label">{fmtTime(minT)}</text>
      <text x={padL + plotW / 2} y={height - 6} textAnchor="middle" className="axis-label">{fmtTime(midEpoch)}</text>
      <text x={width - padR} y={height - 6} textAnchor="end" className="axis-label">{fmtTime(maxT)}</text>
    </svg>
  </div>;
}

function EventFunnelPanel({ steps }) {
  const total = steps[0]?.count ?? 0;
  const formatCount = (value) => value == null ? 'Unavailable' : new Intl.NumberFormat('en-US').format(value);

  return <section className="panel event-funnel-panel">
    <div className="section-head"><div><h2>Event-to-incident funnel</h2><p className="subtle">Event volume across the incident correlation pipeline.</p></div></div>
    <div className="funnel-list">{steps.map((step) => <div className="funnel-step" key={step.label}>
      <div className="funnel-label"><span>{step.label}</span><strong>{formatCount(step.count)}</strong></div>
      <div className="funnel-track"><span style={{ width: `${total && step.count != null ? Math.max(1, (step.count / total) * 100) : 0}%` }}/></div>
    </div>)}
      {steps.length === 0 && <p className="empty-state">No funnel data is available for this run.</p>}
    </div>
  </section>;
}

function RecentIncidentsTable({ incidents, statusOptions, selectedIncident, selectedIncidentId, onSelect, statusFilter, onStatusFilterChange }) {
  return <section className="panel incidents-panel">
    <div className="section-head"><div><h2>Recent incidents</h2><p className="subtle">Select a row to preview its summary.</p></div><label className="overview-filter"><span>Status</span><select aria-label="Filter incidents by status" value={statusFilter} onChange={(event) => onStatusFilterChange(event.target.value)}><option value="All">All statuses</option>{statusOptions.map((status) => <option key={status}>{status}</option>)}</select></label></div>
    <div className="incident-table-wrap"><table className="incidents-table"><thead><tr><th>Incident</th><th>Risk</th><th>Status</th><th>Signals</th><th>First seen</th></tr></thead><tbody>
      {incidents.map((incident) => <tr key={incident.id} className={selectedIncidentId === incident.id ? 'selected' : ''}>
        <td><button type="button" className="incident-select" aria-pressed={selectedIncidentId === incident.id} onClick={() => onSelect(incident.id)}><strong>{incident.id}</strong><span>{incident.title}</span></button></td>
        <td><span className={`severity ${String(incident.severity ?? '').toLowerCase()}`}>{incident.riskScore ?? 'Unavailable'}</span></td>
        <td><span className="incident-status">{incident.status ?? 'Unavailable'}</span></td>
        <td>{incident.alertCount ?? 'Unavailable'} alerts · {incident.stageCount ?? 'Unavailable'} stages</td>
        <td className="mono">{incident.firstSeen}</td>
      </tr>)}
      {incidents.length === 0 && <tr><td colSpan="5" className="empty-state">No incidents match this status.</td></tr>}
    </tbody></table></div>
    {selectedIncident && <div className="incident-selection"><div><span>Selected incident</span><strong>{selectedIncident.title}</strong></div><span className={`severity ${sevKey(selectedIncident.severity)}`}>{selectedIncident.status} · {selectedIncident.riskScore ?? 'Risk unavailable'}</span></div>}
  </section>;
}

function AlertDetailModal({ alert, incident, canResolve, onClose, onResolve }) {
  const dialogRef = useRef(null);
  useModalA11y({ dialogRef, onClose, resetKey: alert.id });
  const { evidence, riskFactors, staticGuidance } = getAlertDetails(alert, incident);

  return <div className="modal-backdrop" onClick={onClose}>
    <section ref={dialogRef} tabIndex="-1" className="panel alert-modal" role="dialog" aria-modal="true" aria-labelledby="alert-modal-title" aria-describedby="alert-modal-description" onClick={(event) => event.stopPropagation()}>
      <header className="alert-modal-header">
        <div><div className="eyebrow">{alert.id} · ALERT</div><h2 id="alert-modal-title">{alert.title}</h2></div>
        <button className="close-btn" type="button" aria-label="Close alert details" onClick={onClose}>×</button>
      </header>
      <div className="alert-modal-summary">
        <div className="alert-modal-severity"><span className="eyebrow">SEVERITY</span><span className={`severity ${sevKey(alert.severity)}`}>{alert.severity ?? 'Unavailable'}</span></div>
        <div className="alert-modal-score"><span className="eyebrow">RISK SCORE</span><strong>{alert.risk ?? '—'}<small> / 100</small></strong></div>
        <div className="alert-modal-status"><span className="eyebrow">STATUS</span><strong>{alert.status}</strong></div>
      </div>
      <dl className="alert-modal-facts">
        <div><dt>Attack stage</dt><dd>{alert.stage}</dd></div>
        <div><dt>Source type</dt><dd>{alert.source ?? 'Unavailable'}</dd></div>
        <div><dt>Source IP</dt><dd>{alert.sourceIp ?? 'Unavailable'}</dd></div>
        <div><dt>Host</dt><dd>{alert.host ?? 'Unavailable'}</dd></div>
        <div><dt>First observed</dt><dd>{alert.time}</dd></div>
      </dl>
      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Explanation &amp; evidence</h3><span>Available source data</span></div>
        <p id="alert-modal-description" className="alert-explanation">{evidence[0].value}</p>
        <dl className="alert-evidence-list">{evidence.slice(1).map((item) => <div key={item.label}><dt>{item.label}</dt><dd>{item.value}</dd></div>)}</dl>
      </section>
      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Risk factors</h3><span>Values supplied by the API</span></div>
        {riskFactors.length > 0 ? <div className="risk-factor-list">{riskFactors.map((factor) => <div className="risk-factor" key={factor.label}>
          <div className="risk-factor-heading"><span>{factor.label}</span><strong>{factor.value}%</strong></div>
          <div className="risk-factor-track" role="progressbar" aria-label={factor.label} aria-valuemin="0" aria-valuemax="100" aria-valuenow={factor.value}><span style={{ width: `${factor.value}%` }}/></div>
        </div>)}</div> : <p className="subtle">No alert-level risk factors were supplied by the API.</p>}
      </section>
      <section className="alert-detail-section">
        <div className="alert-detail-heading"><h3>Frontend static guidance</h3><span>Not returned by the API · no action is executed</span></div>
        <ol className="recommended-actions">{staticGuidance.map((action, index) => <li key={action.title}>
          <span className="action-number">{String(index + 1).padStart(2, '0')}</span>
          <div><span className="action-priority">{action.priority}</span><strong>{action.title}</strong></div>
        </li>)}</ol>
      </section>
      <footer className="alert-modal-footer">
        <button className="button-secondary" type="button" onClick={onClose}>Close</button>
        {canResolve && alert.status !== 'Resolved' && <button className="button-primary" type="button" onClick={() => onResolve(alert.id)}>Mark resolved</button>}
      </footer>
    </section>
  </div>;
}

export default function App() {
  const [runs, setRuns] = useState([]);
  const [runsState, setRunsState] = useState({ status: 'loading', error: null });
  const [runRefreshState, setRunRefreshState] = useState({ status: 'idle', error: null });
  const [reloadRuns, setReloadRuns] = useState(0);
  const [selectedRunId, setSelectedRunId] = useState(null);
  const [runResource, setRunResource] = useState(EMPTY_RUN);
  const [retryRun, setRetryRun] = useState(0);
  const [historyResource, setHistoryResource] = useState({ status: 'idle', error: null, incidents: [] });
  const [retryHistory, setRetryHistory] = useState(0);
  const [detailResource, setDetailResource] = useState({ incidentId: null, status: 'idle', error: null, detail: null });
  const [retryDetail, setRetryDetail] = useState(0);
  const [resolvedAlertIds, setResolvedAlertIds] = useState([]);
  const [selectedStage, setSelectedStage] = useState(0);
  const [query, setQuery] = useState('');
  const [source, setSource] = useState('All sources');
  const [tab, setTab] = useState('Overview');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState('All');
  const [incidentStatusFilter, setIncidentStatusFilter] = useState('All');
  const [replayCount, setReplayCount] = useState(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [theme, setTheme] = useState(readStoredTheme);
  const [showSettings, setShowSettings] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [profileMessage, setProfileMessage] = useState('');
  const [glass, setGlass] = useState(76);
  const [brightness, setBrightness] = useState(readStoredBrightness);
  const [showResolved, setShowResolved] = useState(true);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const profileMenuRef = useRef(null);
  const profileButtonRef = useRef(null);
  const incidentsCache = useRef(new Map());
  const apiConfiguration = getApiConfiguration();
  const dataModeLabel = getDataModeLabel(apiConfiguration.mockEndpoints);
  const mockAlertsEnabled = apiConfiguration.mockEndpoints.includes('alerts');

  // Runs list (first load, and the Retry button of the first-load error screen).
  useEffect(() => {
    let active = true;
    setRunsState({ status: 'loading', error: null });
    incidentsCache.current.clear();
    getRuns()
      .then((availableRuns) => {
        if (!active) return;
        if (availableRuns.length === 0) {
          setRuns([]);
          setSelectedRunId(null);
          setRunsState({ status: 'empty', error: null });
          return;
        }
        setRuns(availableRuns);
        setSelectedRunId((currentRunId) => (
          availableRuns.some((run) => run.id === currentRunId) ? currentRunId : availableRuns[0].id
        ));
        setRunsState({ status: 'ready', error: null });
      })
      .catch((error) => {
        if (active) setRunsState({ status: 'error', error });
      });
    return () => { active = false; };
  }, [reloadRuns]);

  // Everything the selected run needs, fetched together. Switching runs or retrying only touches
  // the content area below the header; the page shell never reloads.
  useEffect(() => {
    if (runsState.status !== 'ready' || !selectedRunId) return undefined;
    let active = true;
    setRunResource({ ...EMPTY_RUN, runId: selectedRunId, status: 'loading' });
    getRunSnapshot(selectedRunId)
      .then((snapshot) => {
        if (active) setRunResource({ ...EMPTY_RUN, ...snapshot, runId: selectedRunId, status: 'ready' });
      })
      .catch((error) => {
        if (active) setRunResource({ ...EMPTY_RUN, runId: selectedRunId, status: 'error', error });
      });
    return () => { active = false; };
  }, [runsState.status, selectedRunId, retryRun]);

  const runReady = runResource.status === 'ready' && runResource.runId === selectedRunId;
  const activeRun = runs.find((run) => run.id === selectedRunId) ?? null;

  useEffect(() => {
    if (runReady) incidentsCache.current.set(selectedRunId, runResource.incidents);
  }, [runReady, selectedRunId, runResource.incidents]);

  // Incident history across runs; runs that were already loaded are served from the cache.
  useEffect(() => {
    if (tab !== 'History' || runsState.status !== 'ready' || runs.length === 0) return undefined;
    let active = true;
    setHistoryResource({ status: 'loading', error: null, incidents: [] });
    Promise.all(runs.map(async (run) => {
      const cached = incidentsCache.current.get(run.id);
      if (cached) return { run, incidents: cached };
      const fetched = await getIncidents(run.id);
      incidentsCache.current.set(run.id, fetched);
      return { run, incidents: fetched };
    }))
      .then((allRunData) => {
        if (!active) return;
        const historyIncidents = allRunData.flatMap(({ run, incidents: runIncidents }) => runIncidents.map((incident) => ({
          runId: run.id,
          runLabel: run.label,
          runDate: run.date,
          incident,
        })));
        setHistoryResource({ status: 'ready', error: null, incidents: historyIncidents });
      })
      .catch((error) => {
        if (active) setHistoryResource({ status: 'error', error, incidents: [] });
      });
    return () => { active = false; };
  }, [tab, runsState.status, runs, retryHistory]);

  const dashboard = useMemo(() => {
    if (!runReady || !activeRun) return null;
    return buildOverview({
      run: activeRun,
      stats: runResource.stats ?? {},
      alerts: runResource.alerts,
      incidents: runResource.incidents,
      stages: runResource.primaryDetail?.stages ?? [],
    });
  }, [runReady, activeRun, runResource.stats, runResource.alerts, runResource.incidents, runResource.primaryDetail]);

  const resolvedSet = useMemo(() => new Set(resolvedAlertIds), [resolvedAlertIds]);
  const withResolved = (list) => mockAlertsEnabled
    ? list.map((alert) => (resolvedSet.has(alert.id) ? { ...alert, status: 'Resolved' } : alert))
    : list;
  const alerts = useMemo(() => withResolved(dashboard?.alerts ?? []), [dashboard, resolvedSet]); // eslint-disable-line react-hooks/exhaustive-deps
  const priorityAlerts = useMemo(() => withResolved(dashboard?.priorityAlerts ?? []), [dashboard, resolvedSet]); // eslint-disable-line react-hooks/exhaustive-deps
  const incidents = useMemo(() => dashboard?.incidents ?? [], [dashboard]);
  const stages = useMemo(() => dashboard?.stages ?? [], [dashboard]);
  const logs = useMemo(() => (runReady ? runResource.eventsPage?.content ?? [] : []), [runReady, runResource.eventsPage]);
  const observedStageCount = stages.filter((stage) => stage.status === 'Observed').length;
  const coveragePercent = Math.round(percentOf(observedStageCount, stages.length));

  useEffect(() => {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Storage can be unavailable (private mode); the theme simply is not remembered.
    }
  }, [theme]);

  useEffect(() => {
    try {
      window.localStorage.setItem(BRIGHTNESS_STORAGE_KEY, brightness);
    } catch {
      // Storage can be unavailable (private mode); the brightness simply is not remembered.
    }
  }, [brightness]);

  useEffect(() => {
    if (!showProfile) return undefined;
    const closeOnOutsidePointer = (event) => {
      if (!profileMenuRef.current?.contains(event.target)) {
        setShowProfile(false);
        setProfileMessage('');
      }
    };
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') {
        setShowProfile(false);
        setProfileMessage('');
        profileButtonRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', closeOnOutsidePointer);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('pointerdown', closeOnOutsidePointer);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [showProfile]);

  const filteredLogs = useMemo(() => {
    const sourceKey = source === 'All sources' ? null : sevKey(source);
    return logs.filter((event) => (
      (!sourceKey || sevKey(event.source) === sourceKey)
      && matchesQuery(buildSearchText([event.id, event.timestamp, event.time, event.source, event.description, event.severity, event.score, event.stage, event.incidentId]), query)
    ));
  }, [logs, source, query]);
  const availableSources = runResource.eventsPage?.availableFilters?.sources;
  const sourceOptions = useMemo(() => [...new Set([
    ...(Array.isArray(availableSources) ? availableSources : []),
    ...logs.map((event) => event.source),
  ].filter((value) => typeof value === 'string').map((value) => value.trim()).filter(Boolean))].sort(), [availableSources, logs]);

  useEffect(() => {
    if (source !== 'All sources' && !sourceOptions.includes(source)) setSource('All sources');
  }, [source, sourceOptions]);
  const knownAlertStatuses = alerts.filter((alert) => alert.status !== 'Unavailable');
  const correlatedAlertsCount = knownAlertStatuses.filter((alert) => sevKey(alert.status) === 'correlated').length;
  const openAlerts = knownAlertStatuses.length
    ? knownAlertStatuses.filter((alert) => sevKey(alert.status) !== 'resolved').length
    : null;
  const filteredAlerts = alerts.filter((alert) => alertSeverityFilter === 'All' || formatAlertSeverity(alert.severity) === alertSeverityFilter);
  const replayAlertCount = dashboard?.replayAlerts.length ?? 0;
  const replayVisibleIds = replayCount === null || !dashboard
    ? null
    : new Set(dashboard.replayAlerts.slice(0, replayCount).map((alert) => alert.id));
  const replayActive = Boolean(dashboard && replayCount !== null && replayCount < replayAlertCount);
  const visiblePriorityAlerts = priorityAlerts.filter((alert) => (
    (!replayVisibleIds || replayVisibleIds.has(alert.id))
    && (alertSeverityFilter === 'All' || formatAlertSeverity(alert.severity) === alertSeverityFilter)
    && (showResolved || sevKey(alert.status) !== 'resolved')
  ));
  const mockIncidentsEnabled = apiConfiguration.mockEndpoints.includes('incidents');
  const statusOptions = useMemo(() => [...new Set([
    ...(mockIncidentsEnabled ? BASE_INCIDENT_STATUSES : []),
    ...incidents.map((incident) => incident.status).filter(Boolean),
  ])], [incidents, mockIncidentsEnabled]);
  const visibleIncidents = useMemo(
    () => incidents.filter((incident) => incidentStatusFilter === 'All' || incident.status === incidentStatusFilter),
    [incidents, incidentStatusFilter],
  );
  const selectedIncident = visibleIncidents.find((incident) => incident.id === selectedIncidentId) || null;
  const detailIncidentId = tab === 'Incident Detail' ? selectedIncident?.id ?? null : null;
  const selectedIncidentDetail = detailResource.incidentId === detailIncidentId && detailResource.status === 'ready'
    ? detailResource.detail
    : null;
  const selectedAlertIncident = selectedAlert
    ? incidents.find((incident) => incident.id === selectedAlert.incidentId) ?? null
    : null;
  const riskSamples = runResource.riskSamples ?? [];
  const sampleScores = riskSamples.map((sample) => toFiniteNumber(sample.riskScore)).filter((score) => score !== null);
  const peakRisk = sampleScores.length ? Math.max(...sampleScores) : null;

  // Keep a valid incident selected whenever the visible list changes.
  useEffect(() => {
    if (!runReady) return;
    setSelectedIncidentId((current) => (
      visibleIncidents.some((incident) => incident.id === current) ? current : visibleIncidents[0]?.id ?? null
    ));
  }, [runReady, visibleIncidents]);

  useEffect(() => {
    if (tab !== 'Incident Detail' || !detailIncidentId || !runReady) return undefined;
    let active = true;
    const primary = runResource.primaryDetail;
    if (primary?.incident?.id === detailIncidentId) {
      setDetailResource({ incidentId: detailIncidentId, status: 'ready', error: null, detail: primary });
      return undefined;
    }
    setDetailResource({ incidentId: detailIncidentId, status: 'loading', error: null, detail: null });
    getIncidentBundle(detailIncidentId)
      .then((detail) => {
        if (active) setDetailResource({ incidentId: detailIncidentId, status: 'ready', error: null, detail });
      })
      .catch((error) => {
        if (active) setDetailResource({ incidentId: detailIncidentId, status: 'error', error, detail: null });
      });
    return () => { active = false; };
  }, [tab, detailIncidentId, runReady, retryDetail, runResource.primaryDetail]);

  useEffect(() => {
    if (replayCount === null || replayCount >= replayAlertCount) return undefined;
    const timerId = window.setTimeout(() => {
      setReplayCount((currentCount) => (currentCount === null ? null : Math.min(currentCount + 1, replayAlertCount)));
    }, 400);
    return () => window.clearTimeout(timerId);
  }, [replayCount, replayAlertCount]);

  const resolveAlert = (id) => {
    if (!mockAlertsEnabled) return;
    setResolvedAlertIds((previous) => previous.includes(id) ? previous : [...previous, id]);
    setSelectedAlert(null);
  };
  const selectIncident = (incidentId) => {
    if (visibleIncidents.some((incident) => incident.id === incidentId)) setSelectedIncidentId(incidentId);
  };
  const openTab = (nextTab) => {
    if (nextTab === 'Incident Detail') {
      const pool = visibleIncidents.length > 0 ? visibleIncidents : incidents;
      const defaultIncident = pool.find((incident) => incident.id === selectedIncidentId) || pool[0];
      if (visibleIncidents.length === 0 && incidents.length > 0) setIncidentStatusFilter('All');
      if (defaultIncident) setSelectedIncidentId(defaultIncident.id);
    }
    setTab(nextTab);
  };
  const selectRun = (runId) => {
    if (!runs.some((run) => run.id === runId)) return;
    setSelectedRunId(runId);
    setReplayCount(null);
    setSelectedStage(0);
    setSelectedIncidentId(null);
    setQuery('');
    setSource('All sources');
    setAlertSeverityFilter('All');
    setIncidentStatusFilter('All');
  };
  const refreshRunData = async () => {
    setRunRefreshState({ status: 'loading', error: null });
    try {
      const availableRuns = await getRuns();
      incidentsCache.current.clear();
      setHistoryResource({ status: 'idle', error: null, incidents: [] });
      if (availableRuns.length === 0) {
        setRuns([]);
        setSelectedRunId(null);
        setRunResource(EMPTY_RUN);
        setRunsState({ status: 'empty', error: null });
        setRunRefreshState({ status: 'idle', error: null });
        return;
      }

      const nextRunId = availableRuns.some((run) => run.id === selectedRunId)
        ? selectedRunId
        : availableRuns[0].id;
      const selectedRunChanged = nextRunId !== selectedRunId;
      setRuns(availableRuns);
      setRunsState({ status: 'ready', error: null });
      setRunRefreshState({ status: 'idle', error: null });
      if (selectedRunChanged) {
        setSelectedRunId(nextRunId);
        setReplayCount(null);
        setSelectedStage(0);
        setSelectedIncidentId(null);
        setQuery('');
        setSource('All sources');
        setAlertSeverityFilter('All');
        setIncidentStatusFilter('All');
      } else {
        setRetryRun((count) => count + 1);
      }
    } catch (error) {
      setRunRefreshState({ status: 'error', error });
    }
  };
  const openIncidentDetail = (runId, incidentId) => {
    if (runId !== selectedRunId) selectRun(runId);
    setIncidentStatusFilter('All');
    setSelectedIncidentId(incidentId);
    setTab('Incident Detail');
  };
  const closeProfile = () => {
    setShowProfile(false);
    setProfileMessage('');
  };

  if (runsState.status === 'error') {
    return <><ParticleTopology theme={theme}/><main className={`app app-shell theme-${theme.toLowerCase()}`}><section className="panel api-state-screen" role="alert"><span className="eyebrow">DATA SOURCE ERROR</span><h1>Dashboard data is unavailable</h1><p className="subtle">{errorMessage(runsState.error)}</p><button className="button-secondary" type="button" onClick={() => setReloadRuns((count) => count + 1)}>Retry</button></section></main></>;
  }
  if (runsState.status === 'empty') {
    return <><ParticleTopology theme={theme}/><main className={`app app-shell theme-${theme.toLowerCase()}`}><section className="panel api-state-screen" role="status"><span className="eyebrow">SENTINEL SOC</span><h1>No runs available</h1><p className="subtle">The configured data source has no runs yet. Ingest a batch of logs through the backend API, then retry.</p><button className="button-secondary" type="button" onClick={() => setReloadRuns((count) => count + 1)}>Retry</button></section></main></>;
  }
  if (runsState.status !== 'ready' || !selectedRunId) {
    return <><ParticleTopology theme={theme}/><main className={`app app-shell theme-${theme.toLowerCase()}`}><section className="panel api-state-screen" role="status"><span className="eyebrow">SENTINEL SOC</span><h1>Loading dashboard data</h1><p className="subtle">Retrieving runs, alerts, incidents and events from the configured data source.</p></section></main></>;
  }

  return <>
    <ParticleTopology theme={theme} />
    <main className={`app app-shell theme-${theme.toLowerCase()} brightness-${brightness.toLowerCase()}`} style={{ '--glass-opacity': glass / 100 }}>
    <header className="topbar"><button className="brand brand-button" type="button" onClick={() => setTab('Overview')} aria-label="Sentinel SOC overview"><span className="brand-mark"><Icon name="shield"/></span><span>SENTINEL<small>SECURITY OPERATIONS</small></span></button>
      <nav className="nav-tabs" aria-label="Primary navigation">{['Overview','Incident Detail','History','Log Explorer'].map(item => <button type="button" key={item} className={tab === item ? 'active' : ''} aria-current={tab === item ? 'page' : undefined} onClick={() => openTab(item)}>{item}</button>)}</nav>
      <div className="top-actions"><span className="demo-pill">{dataModeLabel}</span><button className="icon-btn alert-queue-button" type="button" aria-label={`Open alert queue, ${openAlerts ?? 'unavailable'} open alerts`} onClick={() => setTab('Alerts')}><Icon name="bell"/><span className="alert-count" aria-hidden="true">{openAlerts ?? '—'}</span></button><button className="icon-btn" type="button" aria-label="Settings" onClick={() => setShowSettings(true)}><Icon name="settings"/></button><div className="profile-menu" ref={profileMenuRef}>
        <button ref={profileButtonRef} className="avatar profile-trigger" type="button" aria-label="GA Profile" aria-haspopup="dialog" aria-expanded={showProfile} aria-controls="ga-profile-popover" onClick={() => {setShowProfile((open) => !open);setProfileMessage('');}}>GA</button>
        {showProfile && <div className="profile-popover" id="ga-profile-popover" role="dialog" aria-label="GA Profile">
          <button className="profile-close" type="button" aria-label="Close profile" onClick={closeProfile}>×</button>
          <div className="profile-identity"><span className="profile-popover-avatar" aria-hidden="true">GA</span><span><b>GA Profile</b><small>Demo Account</small></span></div>
          <button className="button-secondary profile-login" type="button" onClick={() => setProfileMessage('Login is a placeholder; authentication is not connected.')}>Login</button>
          {profileMessage && <p className="profile-message" role="status">{profileMessage}</p>}
        </div>}
      </div></div>
    </header>

    <div className="page-heading">
      <div><div className="eyebrow">SENTINEL SOC · INCIDENT OPERATIONS</div><h1>{tab === 'Overview' ? 'Threat overview' : tab === 'Alerts' ? 'Alert queue' : tab}</h1><p className="subtle">{tab === 'Overview' ? 'A consolidated view of detections, correlated activity and investigation signals.' : tab === 'Alerts' ? 'Review alert records from the configured data source.' : tab === 'Log Explorer' ? 'Search and filter events from the active run.' : tab === 'History' ? 'Search incidents across all available runs.' : tab === 'Incident Detail' ? 'Review the selected incident, linked evidence and known relationships.' : ''}</p></div>
      <div className="heading-actions">
        {tab === 'Overview' && <>
          <label className="run-select"><span>Run</span><select aria-label="Select run" value={selectedRunId} onChange={(event) => selectRun(event.target.value)}>{runs.map((run) => <option key={run.id} value={run.id}>{run.label}</option>)}</select></label>
          <button className="button-secondary" type="button" onClick={refreshRunData} disabled={runRefreshState.status === 'loading'}>Refresh data</button>
          <button className="button-secondary" type="button" onClick={() => {setQuery('');setSource('All sources');setAlertSeverityFilter('All');setIncidentStatusFilter('All');}}>Reset filters</button>
          <button className="button-primary" type="button" onClick={() => setTab('Alerts')}>Review alerts <span>→</span></button>
        </>}
        {tab === 'Alerts' && <button className="button-secondary" type="button" onClick={() => setTab('Overview')}>Back to overview</button>}
      </div>
    </div>

    {runRefreshState.status === 'error' && <section className="panel api-state-inline" role="alert"><strong>Run list refresh failed</strong><span>Existing dashboard data remains visible. {errorMessage(runRefreshState.error)}</span><button className="button-secondary" type="button" onClick={refreshRunData}>Retry refresh</button></section>}

    {tab !== 'History' && !runReady && (runResource.status === 'error' && runResource.runId === selectedRunId
      ? <section className="panel api-state-inline" role="alert"><strong>Run data is unavailable</strong><span>{errorMessage(runResource.error)}</span><button className="button-secondary" type="button" onClick={() => setRetryRun((count) => count + 1)}>Retry</button></section>
      : <section className="panel api-state-inline" role="status">Loading run data…</section>)}
    <ErrorBoundary key={`${tab}-${selectedRunId}`}>
    {runReady && tab === 'Overview' && <section className="kpi-grid">
      <article className="panel kpi"><div className="kpi-icon blue"><Icon name="activity"/></div><div><span>Events ingested</span><strong>{dashboard.metrics.eventsIngested?.toLocaleString() ?? 'Unavailable'}</strong><small className="muted">Selected run</small></div></article>
      <article className="panel kpi"><div className="kpi-icon orange"><Icon name="bell"/></div><div><span>Open alerts</span><strong>{openAlerts ?? 'Unavailable'}<small className="total"> / {dashboard.metrics.alertCount} total</small></strong><small className="muted">{mockAlertsEnabled ? 'Status includes local mock resolutions' : correlatedAlertsCount > 0 ? `${correlatedAlertsCount} correlated · not yet resolved` : 'Alert status is reported when supplied by the API'}</small></div></article>
      <article className="panel kpi"><div className="kpi-icon red"><Icon name="shield"/></div><div><span>Active incidents</span><strong>{dashboard.metrics.activeIncidents}<small className="total"> / {dashboard.metrics.incidentCount} total</small></strong><small className="muted">In this run</small></div></article>
      <article className="panel kpi"><div className="kpi-icon green"><Icon name="activity"/></div><div><span>Highest incident risk</span><strong>{dashboard.metrics.highestRisk ?? 'Unavailable'}{dashboard.metrics.highestRisk != null && <span className="out-of">/100</span>}</strong><small className="critical-text">Highest incident risk in this run</small></div></article>
    </section>}

    {runReady && tab === 'Overview' && <>
      <SeverityCountsPanel counts={dashboard.severityCounts}/>
      {dashboard.primaryIncident && stages.length > 0
        ? <AttackChain incident={dashboard.primaryIncident} stages={stages} selected={selectedStage} onSelect={setSelectedStage}/>
        : runResource.primaryError
          ? <section className="panel chain-panel api-state-inline" role="alert"><div><h2>Attack chain summary</h2><strong>Incident detail could not be loaded</strong><span>{errorMessage(runResource.primaryError)}</span><button className="button-secondary" type="button" onClick={() => setRetryRun((count) => count + 1)}>Retry incident detail</button></div></section>
          : <section className="panel chain-panel"><div className="section-head"><div><h2>Attack chain summary</h2><p className="subtle">{dashboard.primaryIncident ? 'No stage data was reported by the API for this incident.' : dashboard.incidents.length > 0 ? 'No incident risk scores are available to rank this run.' : 'No incidents are available for this run.'}</p></div></div></section>}
      <section className="content-grid">
        <article className="panel timeline-panel"><div className="section-head"><div><h2>Risk timeline</h2><p className="subtle">Persisted run-level incident risk assessments · source shown on each point.</p></div><span className="period-select">{riskSamples.length} samples</span></div><div className="timeline-summary"><strong>{peakRisk ?? 'Unavailable'} <small>peak incident risk</small></strong><span>{dashboard.metrics.correlatedEvents?.toLocaleString() ?? 'Unavailable'} of {dashboard.metrics.eventsIngested?.toLocaleString() ?? 'Unavailable'} events correlated</span></div>{sampleScores.length > 0 ? <RiskTimeline samples={riskSamples} peakRisk={peakRisk} mockSamples={apiConfiguration.mockEndpoints.includes('riskSamples')}/> : <p className="empty-state">{riskSamples.length > 0 ? 'Risk assessments are recorded, but no incident risk scores are available to plot.' : 'No persisted risk assessments are available for this run.'}</p>}</article>
        <article className="panel coverage-panel"><div className="section-head"><div><h2>Chain coverage</h2><p className="subtle">Reconstructed incident stages</p></div><span className="coverage-state">{coveragePercent}%</span></div><div className="coverage-ring" style={{ '--coverage': `${coveragePercent}%` }}><div><strong>{coveragePercent}<small>%</small></strong><span>{observedStageCount} / {stages.length} stages</span></div></div><div className="coverage-breakdown">{stages.map((stage)=><div key={stage.id}><span>{stage.name}</span><b>{stage.status}</b></div>)}</div></article>
      </section>
      <section className="overview-lower-grid overview-insights-grid">
        <RiskyEntitiesPanel title="Top Risky Users" entities={dashboard.topRiskyUsers}/>
        <RiskyEntitiesPanel title="Top Risky Hosts & IPs" entities={dashboard.topRiskyHosts}/>
        <EventFunnelPanel steps={dashboard.funnel}/>
      </section>
      <RecentIncidentsTable incidents={visibleIncidents} statusOptions={statusOptions} selectedIncident={selectedIncident} selectedIncidentId={selectedIncident?.id} onSelect={selectIncident} statusFilter={incidentStatusFilter} onStatusFilterChange={setIncidentStatusFilter}/>
      <section className="overview-alerts-grid">
        <section className="panel alerts-panel"><div className="section-head"><div><h2>Alert Feed</h2><p className="subtle">{dataModeLabel} · severity first, then newest event time.</p></div><div className="section-controls"><AlertSeverityControl value={alertSeverityFilter} onChange={setAlertSeverityFilter}/>{apiConfiguration.mockEndpoints.includes('alerts') && <button className="text-button replay-button" type="button" disabled={replayActive} onClick={() => setReplayCount(0)}>{replayActive ? `Replaying ${replayCount}/${dashboard.replayAlerts.length}` : replayCount === null ? 'Replay demo alerts' : 'Replay again'}</button>}<button className="text-button" onClick={() => setTab('Alerts')}>View all alerts →</button></div></div><div className="alert-grid">{visiblePriorityAlerts.slice(0,4).map((alert) => {
          const severity = formatAlertSeverity(alert.severity);
          return <button className="alert-card" key={alert.id} onClick={() => setSelectedAlert(alert)}>
            <div className="alert-card-top"><span className="alert-id">{alert.id}</span><span className={`severity ${severity.toLowerCase()}`}>{severity}</span></div>
            <strong>{alert.title}</strong><small className="alert-rule-name">{alert.ruleName || 'Rule name unavailable'}</small>
            <div className="alert-card-bottom"><span>{alert.source ?? alert.sourceIp ?? alert.host ?? 'Unavailable'} · {alert.time}</span><b>Risk {alert.risk ?? 'Unavailable'}</b></div>
          </button>;
        })}{visiblePriorityAlerts.length === 0 && <p className="empty-state">No alerts match this severity and status filter.</p>}</div><AlertTrendChart alerts={visiblePriorityAlerts}/></section>
        <AlertsByRulePanel rules={dashboard.alertsByRule}/>
      </section>
      <LogsSection logs={filteredLogs} query={query} setQuery={setQuery} source={source} setSource={setSource} sourceOptions={sourceOptions}/>
    </>}

    {runReady && tab === 'Alerts' && <section className="panel full-section"><div className="section-head"><div><h2>Alerts</h2><p className="subtle">{mockAlertsEnabled ? 'Resolve alerts in this local mock session.' : 'Alert status updates are not supported by the current API.'}</p></div><div className="section-controls"><AlertSeverityControl value={alertSeverityFilter} onChange={setAlertSeverityFilter}/><span className="coverage-state">{openAlerts ?? 'Unavailable'} open</span></div></div><div className="alert-list">{filteredAlerts.filter((alert) => showResolved || String(alert.status).toLowerCase() !== 'resolved').map((alert) => {
      const severity = formatAlertSeverity(alert.severity);
      return <button type="button" className="alert-list-row" key={alert.id} onClick={() => setSelectedAlert(alert)}><span className="severity-mark"/><span className="alert-row-main"><b>{alert.title}</b><small>{alert.id} · {alert.source ?? alert.sourceIp ?? alert.host ?? 'Unavailable'} · {alert.time}</small></span><span className={`severity ${severity.toLowerCase()}`}>{severity} · Risk {alert.risk ?? 'Unavailable'}</span><span className="status-text">{alert.status}</span><span aria-hidden="true">→</span></button>;
    })}{filteredAlerts.filter((alert) => showResolved || String(alert.status).toLowerCase() !== 'resolved').length === 0 && <p className="empty-state">No alerts match the current filters.</p>}</div></section>}
    {runReady && tab === 'Log Explorer' && <LogExplorerPage key={selectedRunId} initialPage={runResource.eventsPage} run={dashboard.run} alerts={alerts} onOpenIncident={(incidentId) => openIncidentDetail(selectedRunId, incidentId)} onOpenAlert={(alertId) => {
      const relatedAlert = alerts.find((alert) => alert.id === alertId);
      if (relatedAlert) setSelectedAlert(relatedAlert);
    }}/>}
    {runReady && tab === 'Incident Detail' && !detailIncidentId && <section className="panel api-state-inline" role="status"><strong>No incident is available for this run.</strong><span>Return to Overview and choose a run with incident data to open Incident Detail.</span><button className="button-secondary" type="button" onClick={() => setTab('Overview')}>Return to overview</button></section>}
    {runReady && tab === 'Incident Detail' && detailIncidentId && (detailResource.status === 'loading' || detailResource.incidentId !== detailIncidentId
      ? <section className="panel api-state-inline" role="status">Loading incident detail…</section>
      : detailResource.status === 'error'
        ? <section className="panel api-state-inline" role="alert"><strong>Incident detail is unavailable</strong><span>{errorMessage(detailResource.error)}</span><button className="button-secondary" type="button" onClick={() => setRetryDetail((count) => count + 1)}>Retry</button></section>
        : <IncidentDetailPage key={`${selectedRunId}-${detailIncidentId}`} detail={selectedIncidentDetail} alerts={alerts} logs={logs} onReturn={() => setTab('Overview')}/>)}
    {tab === 'History' && (historyResource.status === 'loading' || historyResource.status === 'idle'
      ? <section className="panel api-state-inline" role="status">Loading incident history…</section>
      : historyResource.status === 'error'
        ? <section className="panel api-state-inline" role="alert"><strong>Incident history is unavailable</strong><span>{errorMessage(historyResource.error)}</span><button className="button-secondary" type="button" onClick={() => setRetryHistory((count) => count + 1)}>Retry</button></section>
        : <IncidentHistoryPage incidents={historyResource.incidents} onOpenIncident={openIncidentDetail}/>)}

    </ErrorBoundary>

    <footer className="footer"><span>Sentinel SOC · {dataModeLabel}</span><span>{dataModeLabel === 'DEMO DATA' ? 'Prototype only · Backend not connected' : 'Only enabled, verified endpoint responses are shown'}</span></footer>

    {showSettings && <div className="modal-backdrop" onClick={() => setShowSettings(false)}>
      <section className="panel settings-modal" role="dialog" aria-modal="true" aria-labelledby="settings-title" onClick={(event) => event.stopPropagation()}>
        <header className="section-head"><div><div className="eyebrow">PREFERENCES</div><h2 id="settings-title">Display settings</h2></div><button className="close-btn" type="button" aria-label="Close settings" onClick={() => setShowSettings(false)}>×</button></header>
        <p className="subtle">Theme and background brightness are saved in this browser; other display preferences reset when the page reloads.</p>
        <label className="setting-row"><span><b>Interface theme</b><small>Choose the surface and accent treatment.</small></span><select aria-label="Interface theme" value={theme} onChange={(event) => setTheme(event.target.value)}><option>Glass</option><option>Cyberpunk</option></select></label>
        <div className="setting-divider"/>
        <label className="setting-row"><span><b>Glass transparency</b><small>Adjust panel transparency to reveal more of the background.</small></span><strong>{glass}%</strong></label>
        <input className="range" type="range" min="45" max="92" value={glass} onChange={(event) => setGlass(Number(event.target.value))}/>
        <div className="setting-divider"/>
        <div className="setting-row"><span><b>Background brightness</b><small>Adjust the background without dimming text or glass panels.</small></span><select aria-label="Background brightness" value={brightness} onChange={(event) => setBrightness(event.target.value)}>{BRIGHTNESS_LEVELS.map((level) => <option key={level}>{level}</option>)}</select></div>
        <div className="setting-divider"/>
        <label className="setting-row"><span><b>Show resolved alerts</b><small>Include resolved items in alert summaries.</small></span><input type="checkbox" checked={showResolved} onChange={(event) => setShowResolved(event.target.checked)}/></label>
        <div className="settings-preview"><span>LIVE PREVIEW · {theme.toUpperCase()}</span><b>{theme} interface</b><small>Changes apply immediately to dashboard surfaces and controls.</small></div>
        <button className="button-primary save-settings" type="button" onClick={() => setShowSettings(false)}>Done</button>
      </section>
    </div>}
    {selectedAlert && <AlertDetailModal alert={selectedAlert} incident={selectedAlertIncident} canResolve={mockAlertsEnabled} onClose={() => setSelectedAlert(null)} onResolve={resolveAlert}/>}
    </main>
  </>;
}

function LogsSection({ logs, query, setQuery, source, setSource, sourceOptions }) {
  return <section className="panel logs-panel compact">
    <div className="section-head"><div><h2>Recent events</h2><p className="subtle">Search checks only the currently loaded recent-event page. Use Log Explorer for full-dataset search.</p></div><span className="log-count">{logs.length} events shown</span></div>
    <div className="log-toolbar">
      <label className="search-box"><Icon name="search"/><input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search events, hosts or actors..." aria-label="Search events"/></label>
      <label className="source-filter"><Icon name="filter"/><select aria-label="Filter events by source" value={source} onChange={(event) => setSource(event.target.value)}><option>All sources</option>{sourceOptions.map((sourceOption) => <option key={sourceOption} value={sourceOption}>{sourceOption}</option>)}</select></label>
    </div>
    <div className="log-table-wrap"><table className="log-table"><thead><tr><th>Timestamp</th><th>Source</th><th>Event description</th><th>Severity</th><th>Score</th></tr></thead><tbody>{logs.map((event)=><tr key={event.id}><td className="mono">{event.time ?? clockTime(event.timestamp) ?? '—'}</td><td><span className="source-pill">{event.source ?? '—'}</span></td><td>{event.description ?? event.title ?? '—'}</td><td>{event.severity ? <span className={`log-severity ${sevKey(event.severity)}`}>{event.severity}</span> : '—'}</td><td className="score-cell">{event.score ?? '—'}</td></tr>)}{logs.length===0 && <tr><td colSpan="5" className="empty-state">No events match the current filters.</td></tr>}</tbody></table></div>
  </section>;
}
