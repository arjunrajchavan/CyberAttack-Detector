import { useEffect, useMemo, useRef, useState } from 'react';
import { getEvents } from '../api/client.js';
import { useModalA11y } from '../hooks/useModalA11y.js';
import { formatUtc } from '../lib/format.js';
import './LogExplorerPage.css';

const ALL_FILTER = 'All';
const UNAVAILABLE_FILTER = '__unavailable__';
const DEFAULT_PAGE_SIZE = 10;

function displayField(value, emptyLabel = 'Empty in source record') {
  if (value === undefined || value === null) return 'Unavailable in source record';
  if (typeof value === 'string' && value.trim() === '') return emptyLabel;
  return value;
}

function displayTimestamp(event) {
  if (!event.timestamp) return displayField(event.time);
  return formatUtc(event.timestamp);
}

function relatedEventsFor(event, events) {
  const entityIds = new Set(event.relatedEntityIds ?? []);
  const explicitIds = new Set(event.relatedEventIds ?? []);
  return events.flatMap((candidate) => {
    if (candidate.id === event.id) return [];
    const sharedEntityId = candidate.relatedEntityIds?.find((entityId) => entityIds.has(entityId));
    if (!explicitIds.has(candidate.id) && !sharedEntityId) return [];
    const sharedEntity = event.relatedEntities?.find((entity) => entity.nodeId === sharedEntityId);
    return [{
      event: candidate,
      relationship: explicitIds.has(candidate.id)
        ? 'Recorded related-event link'
        : `Shared entity: ${sharedEntity?.displayLabel ?? sharedEntityId}`,
    }];
  });
}

function EventDetailModal({ event, events, onClose, onOpenIncident, onOpenAlert, onSelectRelatedEvent }) {
  const dialog = useRef(null);
  const closeButton = useRef(null);
  useModalA11y({ dialogRef: dialog, initialFocusRef: closeButton, onClose, resetKey: event.id });

  const mitreTechniques = Array.isArray(event.mitreTechniqueIds) ? event.mitreTechniqueIds : [];
  const relatedEntities = Array.isArray(event.relatedEntities) ? event.relatedEntities : [];
  const relatedAlerts = Array.isArray(event.relatedAlerts) ? event.relatedAlerts : [];
  const relatedEvents = relatedEventsFor(event, events);

  return <div className="modal-backdrop log-event-backdrop" onMouseDown={(mouseEvent) => {
    if (mouseEvent.target === mouseEvent.currentTarget) onClose();
  }}>
    <section ref={dialog} className="panel log-event-modal" role="dialog" aria-modal="true" aria-labelledby="log-event-title" tabIndex="-1">
      <header className="log-event-modal-header">
        <div><div className="eyebrow">{displayField(event.id)} · EVENT DETAIL</div><h2 id="log-event-title">{displayField(event.title ?? event.description)}</h2></div>
        <button ref={closeButton} className="close-btn" type="button" aria-label="Close event details" onClick={onClose}>×</button>
      </header>
      <dl className="log-event-facts">
        <div><dt>Event ID</dt><dd className="mono">{displayField(event.id)}</dd></div>
        <div><dt>Timestamp</dt><dd className="mono">{displayTimestamp(event)}</dd></div>
        <div><dt>Source</dt><dd>{displayField(event.source)}</dd></div>
        <div><dt>Severity</dt><dd><span className={`log-severity ${(event.severity || '').toLowerCase()}`}>{displayField(event.severity)}</span></dd></div>
        <div><dt>Attack stage</dt><dd>{displayField(event.stage)}</dd></div>
        <div><dt>Score</dt><dd>{displayField(event.score)}</dd></div>
      </dl>

      <section className="log-event-detail-section">
        <h3>Observed evidence</h3>
        <dl className="log-event-evidence">
          <div><dt>Description</dt><dd>{displayField(event.description)}</dd></div>
          <div><dt>Source record</dt><dd>{event.raw ? 'Raw source record is available.' : 'Normalized event; raw payload is unavailable.'}</dd></div>
          <div><dt>Related entity IDs</dt><dd>{event.relatedEntityIds?.length ? event.relatedEntityIds.join(', ') : 'Unavailable — no supported entity link is recorded.'}</dd></div>
        </dl>
        {relatedEntities.length > 0
          ? <ul className="log-event-related-list">{relatedEntities.map((entity) => (
            <li key={entity.nodeId}><strong>{displayField(entity.displayLabel ?? entity.label)}</strong><span>{displayField(entity.entityType ?? entity.type)}</span></li>
          ))}</ul>
          : <p className="log-event-unavailable">Affected entities are unavailable; the source event has no supported entity relationship.</p>}
      </section>

      <section className="log-event-detail-section">
        <h3>Detection interpretation</h3>
        <dl className="log-event-evidence">
          <div><dt>Why flagged</dt><dd>{displayField(event.whyFlagged)}</dd></div>
          <div><dt>MITRE technique</dt><dd>{mitreTechniques.length ? mitreTechniques.join(' / ') : 'Unavailable in source record'}</dd></div>
          <div><dt>Related incident</dt><dd>{event.incidentId
            ? <button className="log-incident-link" type="button" onClick={() => { onClose(); onOpenIncident(event.incidentId); }}>{event.incidentId}</button>
            : 'Unavailable — no incident reference is recorded.'}</dd></div>
        </dl>
        {relatedAlerts.length > 0 && <div className="log-event-related-links">
          <strong>Related alerts</strong>
          {relatedAlerts.map((alert) => <button key={alert.id} className="log-incident-link" type="button" onClick={() => { onClose(); onOpenAlert(alert.id); }}>
            {alert.id}{alert.title ? ` · ${alert.title}` : ''}
          </button>)}
        </div>}
        <div className="log-event-related-section">
          <strong>Related events</strong>
          {relatedEvents.length > 0
            ? <ul className="log-event-related-links">{relatedEvents.map(({ event: relatedEvent, relationship }) => (
              <li key={relatedEvent.id}><button className="log-incident-link" type="button" onClick={() => onSelectRelatedEvent(relatedEvent)}>
                {relatedEvent.id} · {relatedEvent.title ?? relatedEvent.description ?? 'Title unavailable'} <small>{relationship}</small>
              </button></li>
            ))}</ul>
            : <p className="log-event-unavailable">No related-event links are supported by the available evidence.</p>}
        </div>
      </section>
      <footer className="log-event-modal-footer"><button className="button-secondary" type="button" onClick={onClose}>Close</button></footer>
    </section>
  </div>;
}

const LINK_WINDOW_MS = 6 * 60 * 60 * 1000;

function matchAlertForEvent(event, alerts) {
  if (!alerts.length) return null;
  const eventUser = event.user ? String(event.user).toLowerCase() : null;
  const eventIp = event.srcIp ? String(event.srcIp).toLowerCase() : null;
  const eventHost = event.host ? String(event.host).toLowerCase() : null;
  const eventEpoch = Date.parse(String(event.timestamp ?? ''));

  let best = null;
  let bestRank = -1;
  let bestGap = Number.POSITIVE_INFINITY;

  for (const alert of alerts) {
    const alertUser = alert.username ? String(alert.username).toLowerCase() : null;
    const alertIp = alert.sourceIp ? String(alert.sourceIp).toLowerCase() : null;
    const alertHost = alert.host ? String(alert.host).toLowerCase() : null;

    const userMatch = Boolean(eventUser && alertUser && eventUser === alertUser);
    const ipMatch = Boolean(eventIp && alertIp && eventIp === alertIp);
    const hostMatch = Boolean(eventHost && alertHost && eventHost === alertHost);
    if (!userMatch && !ipMatch && !hostMatch) continue;

    const alertEpoch = Date.parse(String(alert.timestamp ?? alert.eventTime ?? ''));
    const hasBothTimes = Number.isFinite(eventEpoch) && Number.isFinite(alertEpoch);
    const gap = hasBothTimes ? Math.abs(eventEpoch - alertEpoch) : 0;
    if (hasBothTimes && gap > LINK_WINDOW_MS) continue;

    const rank = (userMatch ? 4 : 0) + (ipMatch ? 4 : 0) + (hostMatch ? 1 : 0);
    if (rank > bestRank || (rank === bestRank && gap < bestGap)) {
      best = alert;
      bestRank = rank;
      bestGap = gap;
    }
  }
  return best;
}

const SEVERITY_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const RANK_SEVERITY = { 1: 'LOW', 2: 'MEDIUM', 3: 'HIGH', 4: 'CRITICAL' };
const RANK_DEFAULT_SCORE = { 1: 15, 2: 45, 3: 70, 4: 90 };

function deriveSeverityRank(event) {
  const eventType = String(event.eventType ?? event.title ?? '').toUpperCase();
  const outcome = String(event.outcome ?? '').toUpperCase();
  const status = Number(event.statusCode);
  const rows = Number(event.rowsCount);
  const score = Number(event.score);
  const storedRank = SEVERITY_RANK[String(event.severity ?? '').toUpperCase()] ?? 0;

  let derivedRank = 1;
  if (eventType.includes('EXFIL') || eventType.includes('RANSOM') || (Number.isFinite(rows) && rows >= 10000)) {
    derivedRank = 4;
  } else if (
    (Number.isFinite(score) && score >= 70)
    || eventType.includes('ADMIN')
    || eventType.includes('PRIVILEGE')
    || eventType.includes('SUSPICIOUS')
    || eventType.includes('LATERAL')
    || (Number.isFinite(rows) && rows >= 1000)
  ) {
    derivedRank = 3;
  } else if (
    (Number.isFinite(score) && score >= 40)
    || eventType.includes('FAIL')
    || eventType.includes('CREATEACCESSKEY')
    || outcome === 'FAIL'
    || outcome === 'FAILED'
    || outcome === 'FAILURE'
    || outcome === 'DENIED'
    || (Number.isFinite(status) && status >= 400)
  ) {
    derivedRank = 2;
  }
  return Math.max(storedRank, derivedRank);
}

function enrichEventsWithAlerts(events, alerts) {
  return events.map((event) => {
    const matched = alerts.length ? matchAlertForEvent(event, alerts) : null;
    const baseRank = deriveSeverityRank(event);
    const alertRank = matched ? (SEVERITY_RANK[String(matched.severity ?? '').toUpperCase()] ?? 0) : 0;
    const finalRank = Math.max(baseRank, alertRank);
    const nextSeverity = RANK_SEVERITY[finalRank] ?? event.severity ?? 'LOW';
    const currentScore = Number(event.score);
    const alertScore = matched && Number.isFinite(Number(matched.risk)) ? Number(matched.risk) : null;
    const nextScore = Number.isFinite(currentScore) && currentScore > 15
      ? currentScore
      : (alertScore !== null && alertRank >= baseRank ? alertScore : (RANK_DEFAULT_SCORE[finalRank] ?? event.score));

    return {
      ...event,
      severity: nextSeverity,
      score: nextScore,
      stage: event.stage ?? matched?.stage ?? null,
      incidentId: event.incidentId ?? matched?.incidentId ?? null,
      relatedAlerts: event.relatedAlerts?.length ? event.relatedAlerts : (matched ? [matched] : []),
      relatedAlertIds: event.relatedAlertIds?.length ? event.relatedAlertIds : (matched ? [matched.id] : []),
    };
  });
}

export default function LogExplorerPage({ initialPage, run, alerts = [], onOpenIncident, onOpenAlert }) {
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState(ALL_FILTER);
  const [sourceFilter, setSourceFilter] = useState(ALL_FILTER);
  const [stageFilter, setStageFilter] = useState(ALL_FILTER);
  const [incidentFilter, setIncidentFilter] = useState(ALL_FILTER);
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [sortOrder, setSortOrder] = useState('oldest');
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [fetchedPage, setPageData] = useState(null);
  const [fetching, setLoading] = useState(!initialPage);
  const [fetchError, setError] = useState(null);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [retryRequest, setRetryRequest] = useState(0);

  const initialPageMatches = Boolean(
    initialPage
    && initialPage.number === page
    && initialPage.size === pageSize
    && query === ''
    && sortOrder === 'newest'
    && severityFilter === ALL_FILTER
    && sourceFilter === ALL_FILTER
    && stageFilter === ALL_FILTER
    && incidentFilter === ALL_FILTER
    && fromDate === ''
    && toDate === '',
  );

  useEffect(() => {
    if (!run?.id) return undefined;
    if (initialPageMatches) return undefined;
    let active = true;

    setLoading(true);
    setError(null);
    getEvents({
      runId: run.id,
      q: query,
      sourceType: sourceFilter === ALL_FILTER ? '' : sourceFilter,
      severity: severityFilter === ALL_FILTER ? '' : severityFilter,
      stage: stageFilter === ALL_FILTER ? '' : stageFilter,
      incidentId: incidentFilter === ALL_FILTER
        ? '' : incidentFilter,
      from: fromDate,
      to: toDate,
      page,
      size: pageSize,
      sortOrder,
    })
      .then((result) => {
        if (active) {
          setPageData(result);
          setLoading(false);
        }
      })
      .catch((requestError) => {
        if (active) {
          setError(requestError);
          setLoading(false);
        }
      });
    return () => { active = false; };
  }, [
    run?.id,
    initialPageMatches,
    query,
    sourceFilter,
    severityFilter,
    stageFilter,
    incidentFilter,
    fromDate,
    toDate,
    page,
    pageSize,
    sortOrder,
    retryRequest,
  ]);

  const pageData = initialPageMatches ? initialPage : fetchedPage;
  const loading = initialPageMatches ? false : fetching;
  const error = initialPageMatches ? null : fetchError;

  useEffect(() => {
    const trimmed = queryInput.trim();
    if (trimmed === query) return undefined;
    const timer = window.setTimeout(() => {
      setQuery(trimmed);
      setPage(0);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [queryInput, query]);

  const rawEvents = useMemo(() => pageData?.content ?? [], [pageData]);
  const events = useMemo(() => enrichEventsWithAlerts(rawEvents, alerts), [rawEvents, alerts]);
  const options = useMemo(() => ({
    severities: pageData?.availableFilters?.severities ?? [...new Set(events.map((event) => event.severity).filter(Boolean))].sort(),
    sources: pageData?.availableFilters?.sources ?? [...new Set(events.map((event) => event.source).filter(Boolean))].sort(),
    stages: pageData?.availableFilters?.stages ?? [...new Set(events.map((event) => event.stage).filter(Boolean))].sort(),
    incidents: pageData?.availableFilters?.incidents ?? [...new Set(events.map((event) => event.incidentId).filter(Boolean))].sort(),
    hasUnavailableStage: pageData?.availableFilters?.hasUnavailableStage ?? events.some((event) => !event.stage),
    hasUnavailableIncident: pageData?.availableFilters?.hasUnavailableIncident ?? events.some((event) => !event.incidentId),
    hasTimestamps: pageData?.availableFilters?.hasTimestamps ?? events.some((event) => event.timestamp),
  }), [events, pageData?.availableFilters]);

  const filteredEvents = useMemo(() => events.filter((event) => {
    if (severityFilter !== ALL_FILTER && String(event.severity ?? '').toUpperCase() !== String(severityFilter).toUpperCase()) {
      return false;
    }
    if (stageFilter !== ALL_FILTER) {
      if (stageFilter === UNAVAILABLE_FILTER ? Boolean(event.stage) : event.stage !== stageFilter) return false;
    }
    if (incidentFilter !== ALL_FILTER) {
      if (incidentFilter === UNAVAILABLE_FILTER ? Boolean(event.incidentId) : event.incidentId !== incidentFilter) return false;
    }
    return true;
  }), [events, severityFilter, stageFilter, incidentFilter]);

  const resetFilters = () => {
    setQueryInput('');
    setQuery('');
    setSeverityFilter(ALL_FILTER);
    setSourceFilter(ALL_FILTER);
    setStageFilter(ALL_FILTER);
    setIncidentFilter(ALL_FILTER);
    setFromDate('');
    setToDate('');
    setSortOrder('oldest');
    setPage(0);
    setPageSize(DEFAULT_PAGE_SIZE);
  };
  const totalPages = pageData?.totalPages ?? 0;
  const hasFilters = Boolean(
    query
    || queryInput.trim()
    || severityFilter !== ALL_FILTER
    || sourceFilter !== ALL_FILTER
    || stageFilter !== ALL_FILTER
    || incidentFilter !== ALL_FILTER
    || fromDate
    || toDate,
  );
  const hasRecords = (pageData?.totalElements ?? 0) > 0 || filteredEvents.length > 0 || hasFilters;

  return <section className="panel log-explorer-page full-section">
    <div className="section-head">
      <div>
        <h2>Log Explorer</h2>
        <p className="subtle">Events from {run.label}. Missing fields and unsupported relationships are identified explicitly.</p>
      </div>
      <span className="log-count" role="status">{pageData ? `${filteredEvents.length} shown · ${pageData.totalElements} total` : '— events'}</span>
    </div>

    <div className="log-explorer-toolbar">
      <label className="log-explorer-search">
        <span>Search</span>
        <input aria-label="Search log events" type="search" value={queryInput} onChange={(event) => setQueryInput(event.target.value)} placeholder="Search ID, description, evidence or entity"/>
      </label>
      <label className="log-explorer-filter">
        <span>Severity</span>
        <select aria-label="Filter logs by severity" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); setPage(0); }}>
          <option value={ALL_FILTER}>All severities</option>
          {options.severities.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
        </select>
      </label>
      <label className="log-explorer-filter">
        <span>Source</span>
        <select aria-label="Filter logs by source" value={sourceFilter} onChange={(event) => { setSourceFilter(event.target.value); setPage(0); }}>
          <option value={ALL_FILTER}>All sources</option>
          {options.sources.map((source) => <option key={source} value={source}>{source}</option>)}
        </select>
      </label>
      <label className="log-explorer-filter">
        <span>Stage</span>
        <select aria-label="Filter logs by stage" value={stageFilter} onChange={(event) => { setStageFilter(event.target.value); setPage(0); }}>
          <option value={ALL_FILTER}>All stages</option>
          {options.stages.map((stage) => <option key={stage} value={stage}>{stage}</option>)}
          {options.hasUnavailableStage && <option value={UNAVAILABLE_FILTER}>Unavailable</option>}
        </select>
      </label>
      <label className="log-explorer-filter">
        <span>Incident</span>
        <select aria-label="Filter logs by incident" value={incidentFilter} onChange={(event) => { setIncidentFilter(event.target.value); setPage(0); }}>
          <option value={ALL_FILTER}>All incidents</option>
          {options.incidents.map((incidentId) => <option key={incidentId} value={incidentId}>{incidentId}</option>)}
          {options.hasUnavailableIncident && <option value={UNAVAILABLE_FILTER}>No incident reference</option>}
        </select>
      </label>
      {options.hasTimestamps && <>
        <label className="log-explorer-filter">
          <span>From (UTC)</span>
          <input aria-label="Filter logs from date" type="date" value={fromDate} onChange={(event) => { setFromDate(event.target.value); setPage(0); }}/>
        </label>
        <label className="log-explorer-filter">
          <span>Through (UTC)</span>
          <input aria-label="Filter logs through date" type="date" value={toDate} onChange={(event) => { setToDate(event.target.value); setPage(0); }}/>
        </label>
      </>}
      <label className="log-explorer-filter">
        <span>Sort by timestamp</span>
        <select aria-label="Sort logs by timestamp" value={sortOrder} onChange={(event) => { setSortOrder(event.target.value); setPage(0); }}>
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
        </select>
      </label>
      <label className="log-explorer-filter">
        <span>Rows per page</span>
        <select aria-label="Select log page size" value={pageSize} onChange={(event) => { setPageSize(Number(event.target.value)); setPage(0); }}>
          {[5, 10, 25].map((size) => <option key={size} value={size}>{size}</option>)}
        </select>
      </label>
      <button className="button-secondary log-explorer-reset" type="button" onClick={resetFilters}>Reset filters</button>
      {alerts.some((alert) => alert.incidentId) && (
        <button
          className="button-secondary log-explorer-reset"
          type="button"
          onClick={() => {
            const target = alerts.find((a) => a.username)?.username || alerts.find((a) => a.sourceIp)?.sourceIp || '';
            setQueryInput(target);
            setQuery(target);
            setSortOrder('oldest');
            setPage(0);
          }}
        >
          Show incident events
        </button>
      )}
    </div>

    {pageData?.clientFiltered && <p className="log-explorer-contract-note" role="note">Severity, stage and incident filters only inspect the current API page. The current event response does not supply these fields; search, source, date range, sorting and pagination are handled by the backend.</p>}
    {loading && <div className="log-explorer-state" role="status">Loading events…</div>}
    {error && <div className="log-explorer-state log-explorer-error" role="alert">
      <strong>Events could not be loaded</strong><span>{error.message}{error.status ? ` (HTTP ${error.status})` : ''}</span>
      <button className="button-secondary" type="button" onClick={() => setRetryRequest((count) => count + 1)}>Retry</button>
    </div>}
    {!loading && !error && !hasRecords && (
      <div className="log-explorer-empty" role="status"><strong>No events available</strong><span>This run has no event records.</span></div>
    )}
    {!loading && !error && hasRecords && filteredEvents.length === 0 && (
      <div className="log-explorer-empty" role="status"><strong>No matching events</strong><span>Adjust or reset the current search and filters.</span></div>
    )}
    {!loading && !error && filteredEvents.length > 0 && <>
      <div className="log-explorer-table-wrap">
        <table className="log-explorer-table">
          <thead><tr><th>Event ID</th><th>Timestamp</th><th>Source</th><th>Severity</th><th>Stage</th><th>Incident</th><th>Description</th></tr></thead>
          <tbody>{filteredEvents.map((event) => (
            <tr key={event.id}>
              <td><button className="log-event-open" type="button" onClick={() => setSelectedEvent(event)} aria-label={`View details for event ${event.id}`}>{event.id}</button></td>
              <td className="mono"><time dateTime={event.timestamp || undefined}>{displayTimestamp(event)}</time></td>
              <td><span className="source-pill">{displayField(event.source)}</span></td>
              <td><span className={`log-severity ${(event.severity || '').toLowerCase()}`}>{displayField(event.severity)}</span></td>
              <td>{event.stage ? String(event.stage).replace(/_/g, ' ') : <span className="subtle">No alert stage</span>}</td>
              <td>{event.incidentId
                ? <button className="log-incident-link" type="button" onClick={() => onOpenIncident(event.incidentId)} aria-label={`Open Incident Detail for ${event.incidentId}`}>{event.incidentId}</button>
                : <span className="subtle">No incident</span>}
              </td>
              <td className="log-event-description">{displayField(event.description)}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </>}
    {!loading && !error && totalPages > 1 && <nav className="log-pagination" aria-label="Log event pages">
      <span>Page {page + 1} of {totalPages} · {pageData.totalElements} total events</span>
      <div><button className="button-secondary" type="button" disabled={page <= 0} onClick={() => setPage((currentPage) => Math.max(0, currentPage - 1))}>Previous</button>
        <button className="button-secondary" type="button" disabled={page + 1 >= totalPages} onClick={() => setPage((currentPage) => currentPage + 1)}>Next</button></div>
    </nav>}
    {selectedEvent && <EventDetailModal
      event={selectedEvent}
      events={events}
      onClose={() => setSelectedEvent(null)}
      onOpenIncident={onOpenIncident}
      onOpenAlert={onOpenAlert}
      onSelectRelatedEvent={setSelectedEvent}
    />}
  </section>;
}
