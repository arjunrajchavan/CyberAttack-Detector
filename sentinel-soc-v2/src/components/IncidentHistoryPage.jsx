import { useMemo, useState } from 'react';
import { toEpoch } from '../lib/format.js';
import { matchesQuery } from '../lib/search.js';
import './IncidentHistoryPage.css';

const ALL_FILTER = 'All';

function firstSeenValue(record) {
  const { firstSeenAt, firstSeen } = record.incident;
  return toEpoch(firstSeenAt) || toEpoch(firstSeen, record.runDate);
}

export default function IncidentHistoryPage({ incidents, onOpenIncident }) {
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState(ALL_FILTER);
  const [statusFilter, setStatusFilter] = useState(ALL_FILTER);
  const [runFilter, setRunFilter] = useState(ALL_FILTER);
  const [sortOrder, setSortOrder] = useState('newest');

  const options = useMemo(() => ({
    severities: [...new Set(incidents.map(({ incident }) => incident.severity).filter(Boolean))].sort(),
    statuses: [...new Set(incidents.map(({ incident }) => incident.status).filter(Boolean))].sort(),
    runs: [...new Map(incidents.map((record) => [record.runId, record.runLabel])).entries()],
  }), [incidents]);

  const filteredIncidents = useMemo(() => {
    return incidents
      .filter(({ incident, runId }) => (
        (severityFilter === ALL_FILTER || incident.severity === severityFilter)
        && (statusFilter === ALL_FILTER || incident.status === statusFilter)
        && (runFilter === ALL_FILTER || runId === runFilter)
        && matchesQuery(`${incident.id} ${incident.title}`, query)
      ))
      .sort((left, right) => {
        const difference = firstSeenValue(left) - firstSeenValue(right);
        return (sortOrder === 'newest' ? -difference : difference)
          || left.incident.id.localeCompare(right.incident.id);
      });
  }, [incidents, query, runFilter, severityFilter, sortOrder, statusFilter]);

  const resetFilters = () => {
    setQuery('');
    setSeverityFilter(ALL_FILTER);
    setStatusFilter(ALL_FILTER);
    setRunFilter(ALL_FILTER);
    setSortOrder('newest');
  };

  return <section className="panel history-page full-section">
    <div className="section-head">
      <div>
        <h2>Incident history</h2>
        <p className="subtle">Incidents from all available runs. Opening one updates the active run.</p>
      </div>
      <span className="history-result-count" role="status">{filteredIncidents.length} of {incidents.length} incidents</span>
    </div>

    {incidents.length === 0 ? (
      <div className="history-empty" role="status">
        <strong>No incidents available</strong>
        <span>There are no incident records in the available runs.</span>
      </div>
    ) : <>
      <div className="history-toolbar">
        <label className="history-search">
          <span>Search</span>
          <input aria-label="Search incidents by ID or title" type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Incident ID or title"/>
        </label>
        <label className="history-filter">
          <span>Severity</span>
          <select aria-label="Filter history by severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
            <option value={ALL_FILTER}>All severities</option>
            {options.severities.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
          </select>
        </label>
        <label className="history-filter">
          <span>Status</span>
          <select aria-label="Filter history by status" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value={ALL_FILTER}>All statuses</option>
            {options.statuses.map((status) => <option key={status} value={status}>{status}</option>)}
          </select>
        </label>
        <label className="history-filter">
          <span>Run</span>
          <select aria-label="Filter history by run" value={runFilter} onChange={(event) => setRunFilter(event.target.value)}>
            <option value={ALL_FILTER}>All runs</option>
            {options.runs.map(([runId, runLabel]) => <option key={runId} value={runId}>{runLabel}</option>)}
          </select>
        </label>
        <label className="history-filter">
          <span>Sort</span>
          <select aria-label="Sort history by first seen" value={sortOrder} onChange={(event) => setSortOrder(event.target.value)}>
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </select>
        </label>
        <button className="button-secondary history-reset" type="button" onClick={resetFilters}>Reset filters</button>
      </div>

      <div className="history-table-wrap">
        <table className="history-table">
          <thead><tr><th>Incident</th><th>Severity</th><th>Risk</th><th>Status</th><th>First seen</th><th>Last seen</th><th>Run</th><th>Action</th></tr></thead>
          <tbody>
            {filteredIncidents.map(({ incident, runId, runLabel, runDate }) => (
              <tr key={`${runId}:${incident.id}`}>
                <td><div className="history-incident"><strong>{incident.id}</strong><span>{incident.title || 'Title unavailable'}</span></div></td>
                <td><span className={`severity ${String(incident.severity ?? '').toLowerCase()}`}>{incident.severity || 'Unavailable'}</span></td>
                <td className="history-risk">{incident.riskScore ?? 'Unavailable'}{incident.riskScore != null && <small> / 100</small>}</td>
                <td><span className="history-status">{incident.status || 'Unavailable'}</span></td>
                <td className="mono">{incident.firstSeen || 'Unavailable'}</td>
                <td className="mono">{incident.lastSeen || 'Unavailable'}</td>
                <td className="history-run">{runLabel}<small>{runDate || 'Unavailable'}</small></td>
                <td><button className="history-open" type="button" onClick={() => onOpenIncident(runId, incident.id)} aria-label={`Open Incident Detail for ${incident.id}`}>Open detail</button></td>
              </tr>
            ))}
            {filteredIncidents.length === 0 && <tr><td className="history-no-results" colSpan="8">No incidents match this search and filter combination. Adjust or reset the filters.</td></tr>}
          </tbody>
        </table>
      </div>
    </>}
  </section>;
}
