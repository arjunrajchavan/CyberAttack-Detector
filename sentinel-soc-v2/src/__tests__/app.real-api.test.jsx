import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

const T = (m) => `2026-12-18T09:${m}:00Z`;
const errors = () => console.error.mock.calls.filter(([message]) => !String(message).includes('not wrapped in act'));
const backend = {
  '/runs': [{ runId: 'live-1', events: 1000, skipped: 0, alerts: 2, incidents: 1, firstSeen: T('00'), lastSeen: T('30'), ingestedAt: T('31') }],
  '/runs/live-1/risk-samples': [{ runId: 'live-1', observedAt: T('31'), riskScore: 96, anomalySource: 'ML', incidentCount: 1 }],
  '/stats': {
    runId: 'live-1',
    events: 1000,
    alerts: 2,
    incidents: 1,
    criticalIncidents: 1,
    topRisky: [{ name: 'svc-live', type: 'USER', score: 80 }],
    alertsByRule: [{ ruleName: 'Failed login sequence', count: 2 }],
    alertsBySeverity: [{ severity: 'HIGH', count: 2 }],
  },
  '/alerts': [
    { id: 'A1', title: 'Odd login', description: 'Repeated authentication failures.', ruleName: 'Failed login sequence', severity: 'HIGH', sourceIp: '203.0.113.8', username: 'svc-live', detectedAt: T('11'), eventTime: T('10'), mitreTag: 'T1110', stage: 'CREDENTIAL_ACCESS', host: 'gateway-1', hosts: 'gateway-1', runId: 'live-1', incidentId: 'I1' },
    { id: 'A2', title: 'Successful login', description: 'Successful login after failures.', ruleName: 'Failed login sequence', severity: 'HIGH', sourceIp: '203.0.113.8', username: 'svc-live', detectedAt: T('21'), eventTime: T('20'), mitreTag: 'T1078', stage: 'INITIAL_ACCESS', host: 'gateway-1', hosts: 'gateway-1', runId: 'live-1', incidentId: 'I1' },
  ],
  '/incidents': [{ id: 'I1', runId: 'live-1', title: 'Live incident', severity: 'CRITICAL', riskScore: 96, status: 'OPEN', primaryUser: 'svc-live', primaryIp: '203.0.113.8', firstSeen: T('10'), lastSeen: T('20'), alertCount: 2, stageCount: 2 }],
  '/incidents/I1': {
    id: 'I1',
    runId: 'live-1',
    title: 'Live incident',
    severity: 'CRITICAL',
    riskScore: 96,
    status: 'OPEN',
    primaryUser: 'svc-live',
    primaryIp: '203.0.113.8',
    firstSeen: T('10'),
    lastSeen: T('20'),
    alertCount: 2,
    stageCount: 2,
    stages: [
      { id: '01', name: 'CREDENTIAL_ACCESS', status: 'Observed', risk: null, source: null, host: 'gateway-1', timestamp: T('10'), detail: 'Repeated authentication failures.', mitreTechniqueIds: ['T1110'], relatedAlertIds: ['A1'], relatedEventIds: [] },
      { id: '02', name: 'INITIAL_ACCESS', status: 'Observed', risk: null, source: null, host: 'gateway-1', timestamp: T('20'), detail: 'Successful login after failures.', mitreTechniqueIds: ['T1078'], relatedAlertIds: ['A2'], relatedEventIds: [] },
    ],
    timeline: [
      { id: 'A1', timestamp: T('10'), stage: 'CREDENTIAL_ACCESS', stageId: '01', mitreTag: 'T1110', ruleName: 'Failed login sequence', severity: 'HIGH', title: 'Odd login', description: 'Repeated authentication failures.', username: 'svc-live', sourceIp: '203.0.113.8', host: 'gateway-1', count: 1, relatedAlertIds: ['A1'] },
      { id: 'A2', timestamp: T('20'), stage: 'INITIAL_ACCESS', stageId: '02', mitreTag: 'T1078', ruleName: 'Failed login sequence', severity: 'HIGH', title: 'Successful login', description: 'Successful login after failures.', username: 'svc-live', sourceIp: '203.0.113.8', host: 'gateway-1', count: 1, relatedAlertIds: ['A2'] },
    ],
    scoreBreakdown: { severityWeight: 1.0, anomalyScore: 0.8, anomalyFactor: 0.9, assetCriticality: 1.0, stageMultiplier: 1.2, riskScore: 96, anomalySource: 'FALLBACK', anomalyReasons: ['failedLogins = 10 (typical 1)'] },
    actions: [{ id: 'action-1', text: 'Review the account activity', severity: 'HIGH', status: 'PENDING', approvedAt: null }],
    analystNotes: 'Reviewed the source IP with the account owner.',
  },
  '/incidents/I1/graph': {
    nodes: [
      { id: 'ip:203.0.113.8', type: 'IP', label: '203.0.113.8', risk: 96, relatedStageIds: ['01', '02'], relatedAlertIds: ['A1', 'A2'] },
      { id: 'user:svc-live', type: 'USER', label: 'svc-live', risk: 96, relatedStageIds: ['01', '02'], relatedAlertIds: ['A1', 'A2'] },
      { id: 'host:gateway-1', type: 'HOST', label: 'gateway-1', risk: 60, relatedStageIds: ['01', '02'], relatedAlertIds: ['A1', 'A2'] },
    ],
    edges: [{ id: 'e1', source: 'ip:203.0.113.8', target: 'host:gateway-1', label: 'BRUTE_FORCE', stage: 'CREDENTIAL_ACCESS', timestamp: T('10'), attackPath: true, stageId: '01', relatedAlertId: 'A1' }],
  },
  '/events': {
    content: [{ id: 'E1', timestamp: T('05'), sourceType: 'AUTH', host: 'gateway-1', user: 'svc-live', srcIp: '203.0.113.8', eventType: 'LOGIN_FAILED', outcome: 'FAILURE', process: null, resource: null, httpMethod: null, statusCode: null, rowsCount: null, raw: 'AUTH raw source record', mitreTag: null, anomalyScore: null, ingestedAt: T('06'), runId: 'live-1' }],
    totalElements: 1,
    totalPages: 1,
    page: 0,
    size: 10,
    availableFilters: { sources: ['AUTH'] },
  },
};

let calls;
let responseOverrides;
let failedPaths;
let runListResponses;
let runListRequestCount;
let runListFailureAt;
beforeEach(() => {
  vi.resetModules();
  vi.stubEnv('VITE_USE_MOCK', 'false');
  vi.stubEnv('VITE_API_BASE', 'http://backend.test/api');
  vi.stubEnv('VITE_API_TOKEN', 'secret-token');
  calls = [];
  responseOverrides = new Map();
  failedPaths = new Map();
  runListResponses = new Map();
  runListRequestCount = 0;
  runListFailureAt = null;
  vi.stubGlobal('fetch', vi.fn(async (url, init) => {
    const u = new URL(String(url));
    const path = u.pathname.replace('/api', '');
    calls.push({ origin: u.origin, path, search: u.searchParams, headers: init.headers });
    if (path === '/runs') {
      runListRequestCount += 1;
      if (runListRequestCount === runListFailureAt) {
        return new Response(JSON.stringify({ message: 'run list offline' }), { status: 500 });
      }
      const body = runListResponses.get(runListRequestCount) ?? backend[path];
      return new Response(JSON.stringify(body), { status: 200 });
    }
    if (failedPaths.has(path)) {
      return new Response(JSON.stringify({ message: failedPaths.get(path) }), { status: 500 });
    }
    const body = responseOverrides.has(path) ? responseOverrides.get(path) : backend[path];
    if (!body) return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
    return new Response(JSON.stringify(body), { status: 200 });
  }));
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('App (real API adapter)', () => {
  it('uses API-provided event sources in the Overview filter and documents the recent-page search scope', async () => {
    const { default: App } = await import('../App.jsx');
    const user = userEvent.setup();
    render(<App />);

    const sourceFilter = await screen.findByLabelText('Filter events by source');
    expect([...sourceFilter.options].map((option) => option.value)).toContain('AUTH');
    expect([...sourceFilter.options].map((option) => option.value)).not.toContain('Identity');
    expect(screen.getByText(/Search checks only the currently loaded recent-event page\. Use Log Explorer for full-dataset search\./)).toBeTruthy();

    await user.selectOptions(sourceFilter, 'AUTH');
    expect(screen.getByText('AUTH raw source record')).toBeTruthy();
  });

  it('keeps all backend graph relationships while spacing labels around the shared node pair', async () => {
    const { default: App } = await import('../App.jsx');
    const user = userEvent.setup();
    responseOverrides.set('/incidents/I1/graph', {
      relationshipStatus: 'available',
      nodes: [
        { id: 'ip:203.0.113.45', type: 'IP', label: '203.0.113.45', relatedStageIds: ['01', '02', '03'], relatedAlertIds: ['A1', 'A2'] },
        { id: 'user:jdoe', type: 'USER', label: 'jdoe', relatedStageIds: ['02', '03', '04', '05', '06', '07'], relatedAlertIds: ['A1', 'A2', 'A3', 'A4', 'A5'] },
        { id: 'host:vpn-gw', type: 'HOST', label: 'vpn-gw', relatedStageIds: ['02', '03'], relatedAlertIds: ['A1', 'A2'] },
        { id: 'host:db-01', type: 'HOST', label: 'db-01', relatedStageIds: ['02', '05', '07'], relatedAlertIds: ['A3', 'A4', 'A5'] },
        { id: 'host:app-02', type: 'HOST', label: 'app-02', relatedStageIds: ['05'], relatedAlertIds: ['A3'] },
        { id: 'host:fs-03', type: 'HOST', label: 'fs-03', relatedStageIds: ['05'], relatedAlertIds: ['A3'] },
      ],
      edges: [
        { id: 'e1', source: 'ip:203.0.113.45', target: 'host:vpn-gw', label: 'BRUTE_FORCE', stage: 'CREDENTIAL_ACCESS', stageId: '02', relatedAlertId: 'A1' },
        { id: 'e2', source: 'ip:203.0.113.45', target: 'user:jdoe', label: 'LOGIN_AFTER_BRUTE_FORCE', stage: 'INITIAL_ACCESS', stageId: '03', relatedAlertId: 'A2' },
        { id: 'e3', source: 'user:jdoe', target: 'host:db-01', label: 'LATERAL_MOVEMENT', stage: 'LATERAL_MOVEMENT', stageId: '05', relatedAlertId: 'A3' },
        { id: 'e4', source: 'user:jdoe', target: 'host:app-02', label: 'LATERAL_MOVEMENT', stage: 'LATERAL_MOVEMENT', stageId: '05', relatedAlertId: 'A3' },
        { id: 'e5', source: 'user:jdoe', target: 'host:fs-03', label: 'LATERAL_MOVEMENT', stage: 'LATERAL_MOVEMENT', stageId: '05', relatedAlertId: 'A3' },
        { id: 'e6', source: 'user:jdoe', target: 'host:db-01', label: 'SUSPICIOUS_PROCESS', stage: 'CREDENTIAL_ACCESS', stageId: '02', relatedAlertId: 'A4' },
        { id: 'e7', source: 'user:jdoe', target: 'host:db-01', label: 'DATA_EXFILTRATION', stage: 'EXFILTRATION', stageId: '07', relatedAlertId: 'A5' },
      ],
    });
    render(<App />);

    await screen.findByText('Live incident');
    await user.click(within(screen.getByRole('navigation', { name: 'Primary navigation' }))
      .getByRole('button', { name: 'Incident Detail' }));
    const graph = await screen.findByRole('img', { name: 'Attack path graph with 6 entities and 7 supported relationships' });
    const nodes = [...graph.querySelectorAll('.incident-graph-node')];
    const edges = [...graph.querySelectorAll('.incident-graph-edge')];
    const labels = edges.map((edge) => edge.querySelector('text'));

    expect(nodes).toHaveLength(6);
    expect(edges).toHaveLength(7);
    expect(labels.map((label) => label.textContent)).toContain('BRUTE_FORCE');
    expect(labels.map((label) => label.textContent)).toContain('DATA_EXFILTRATION');

    const boxes = labels.map((label) => {
      const x = Number(label.getAttribute('x'));
      const y = Number(label.getAttribute('y'));
      const halfWidth = label.textContent.length * 2.7;
      return { left: x - halfWidth, right: x + halfWidth, top: y - 11, bottom: y + 4 };
    });
    const nodeBoxes = nodes.map((node) => {
      const rect = node.querySelector('rect');
      const x = Number(rect.getAttribute('x'));
      const y = Number(rect.getAttribute('y'));
      return {
        left: x,
        right: x + Number(rect.getAttribute('width')),
        top: y,
        bottom: y + Number(rect.getAttribute('height')),
      };
    });
    for (let first = 0; first < boxes.length; first += 1) {
      expect(nodeBoxes.some((node) => (
        boxes[first].left < node.right
        && boxes[first].right > node.left
        && boxes[first].top < node.bottom
        && boxes[first].bottom > node.top
      ))).toBe(false);
      for (let second = first + 1; second < boxes.length; second += 1) {
        const overlaps = boxes[first].left < boxes[second].right
          && boxes[first].right > boxes[second].left
          && boxes[first].top < boxes[second].bottom
          && boxes[first].bottom > boxes[second].top;
        expect(overlaps).toBe(false);
      }
    }
  });

  it('applies and persists background brightness independently of the theme', async () => {
    const originalStorage = Object.getOwnPropertyDescriptor(window, 'localStorage');
    const storedValues = new Map();
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      value: {
        getItem: (key) => storedValues.get(key) ?? null,
        setItem: (key, value) => storedValues.set(key, String(value)),
        removeItem: (key) => storedValues.delete(key),
      },
    });
    try {
      const { default: App } = await import('../App.jsx');
      const user = userEvent.setup();
      const { unmount } = render(<App />);

      await screen.findByText('Live incident');
      await user.click(screen.getByRole('button', { name: 'Settings' }));
      const brightness = screen.getByLabelText('Background brightness');
      expect(brightness.value).toBe('Balanced');
      for (const level of ['Light', 'Soft', 'Light', 'Soft', 'Light']) {
        await user.selectOptions(brightness, level);
        expect(document.querySelector('main.app-shell').classList.contains(`brightness-${level.toLowerCase()}`)).toBe(true);
      }
      await waitFor(() => expect(storedValues.get('sentinel-soc-brightness')).toBe('Light'));

      unmount();
      render(<App />);
      await screen.findByText('Live incident');
      await user.click(screen.getByRole('button', { name: 'Settings' }));
      expect(screen.getByLabelText('Background brightness').value).toBe('Light');
    } finally {
      if (originalStorage) Object.defineProperty(window, 'localStorage', originalStorage);
      else delete window.localStorage;
    }
  });

  it('opens the GA profile popover and closes it from its controls and outside clicks', async () => {
    const { default: App } = await import('../App.jsx');
    const user = userEvent.setup();
    render(<App />);

    await screen.findByText('Live incident');
    const trigger = screen.getByRole('button', { name: 'GA Profile' });
    await user.click(trigger);
    const profile = screen.getByRole('dialog', { name: 'GA Profile' });
    expect(within(profile).getByText('Demo Account')).toBeTruthy();
    expect(within(profile).getByText('GA')).toBeTruthy();
    await user.click(within(profile).getByRole('button', { name: 'Login' }));
    expect(screen.getByRole('status').textContent).toMatch(/authentication is not connected/i);
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'GA Profile' })).toBeNull());

    await user.click(trigger);
    await user.click(within(screen.getByRole('navigation', { name: 'Primary navigation' }))
      .getByRole('button', { name: 'History' }));
    await screen.findByText('Incident history');
    expect(screen.queryByRole('dialog', { name: 'GA Profile' })).toBeNull();
  });

  it('renders actual backend DTOs and preserves API relationships and provenance', async () => {
    const { default: App } = await import('../App.jsx');
    const { adaptEvent, adaptGraph, adaptIncidentDetail, getEvents } = await import('../api/client.js');
    const user = userEvent.setup();
    render(<App />);
    expect((await screen.findAllByText('Live incident')).length).toBeGreaterThan(0);
    expect(screen.getByText('API DATA')).toBeTruthy();
    expect(screen.queryByText('DEMO DATA')).toBeNull();
    expect(screen.queryByText(/LOCAL PROTOTYPE/i)).toBeNull();
    expect(document.body.textContent).not.toMatch(/INC-24|Primary investigation/);

    expect(calls.every((call) => call.headers.Authorization === 'Bearer secret-token')).toBe(true);
    expect(calls.every((call) => call.origin === 'http://backend.test')).toBe(true);
    expect(calls.find((call) => call.path === '/alerts').search.get('runId')).toBe('live-1');
    expect(calls.some((call) => call.path === '/runs/live-1/risk-samples')).toBe(true);

    await user.click(document.querySelector('button.alert-card'));
    expect(await screen.findByRole('dialog')).toBeTruthy();
    expect(screen.getByText('No alert-level risk factors were supplied by the API.')).toBeTruthy();
    expect(screen.getByText('Frontend static guidance')).toBeTruthy();
    await user.keyboard('{Escape}');

    const nav = within(screen.getByRole('navigation', { name: 'Primary navigation' }));
    await user.click(nav.getByRole('button', { name: 'Incident Detail' }));
    await waitFor(() => expect(errors()).toEqual([]));
    expect(await screen.findByText('Attack chain')).toBeTruthy();
    expect(screen.getByText('2 STAGES')).toBeTruthy();
    expect(screen.getByText('Not reported by API')).toBeTruthy();
    const graphImage = screen.getByRole('img', { name: 'Attack path graph with 3 entities and 1 supported relationships' });
    const userNode = [...graphImage.querySelectorAll('.incident-graph-node')]
      .find((node) => node.querySelector('title')?.textContent.includes('svc-live'));
    const userRect = userNode.querySelector('rect');
    const edgeLabel = graphImage.querySelector('.incident-graph-edge text');
    const labelX = Number(edgeLabel.getAttribute('x'));
    const labelY = Number(edgeLabel.getAttribute('y'));
    const labelHalfWidth = edgeLabel.textContent.length * 3;
    const rectX = Number(userRect.getAttribute('x'));
    const rectY = Number(userRect.getAttribute('y'));
    const labelOverlapsUserNode = labelX + labelHalfWidth > rectX
      && labelX - labelHalfWidth < rectX + Number(userRect.getAttribute('width'))
      && labelY + 4 > rectY
      && labelY - 9 < rectY + Number(userRect.getAttribute('height'));
    expect(graphImage.querySelectorAll('.incident-graph-node')).toHaveLength(3);
    expect(graphImage.querySelectorAll('.incident-graph-edge path')).toHaveLength(1);
    expect(labelOverlapsUserNode).toBe(false);
    expect(screen.getByText(/Built-in fallback scorer \(not ML-generated\)/)).toBeTruthy();
    expect(screen.getByText('Review the account activity')).toBeTruthy();
    expect(screen.getByText('Reviewed the source IP with the account owner.')).toBeTruthy();
    expect(screen.getByText('Recorded relationships')).toBeTruthy();

    await user.click(nav.getByRole('button', { name: 'Log Explorer' }));
    expect(await screen.findByText('AUTH raw source record')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'View details for event E1' }));
    expect(await screen.findByText('Raw source record is available.')).toBeTruthy();
    await user.keyboard('{Escape}');
    await user.click(nav.getByRole('button', { name: 'History' }));
    expect(await screen.findByText('Incident history')).toBeTruthy();

    const detail = adaptIncidentDetail(backend['/incidents/I1']);
    expect(detail.stages[0].id).toBe('01');
    expect(detail.stages[0].mitreTechniqueIds).toEqual(['T1110']);
    expect(detail.stages[0].relatedAlertIds).toEqual(['A1']);
    expect(detail.timeline[0].stageId).toBe('01');
    expect(detail.actions[0].text).toBe('Review the account activity');
    expect(detail.analystNotes).toContain('account owner');
    expect(detail.risk.inputs.anomalyScore.value).toBe(0.8);
    expect(detail.risk.computedScore).toBe(100);

    const graph = adaptGraph(backend['/incidents/I1/graph']);
    expect(graph.edges[0].relatedAlertId).toBe('A1');
    expect(graph.edges[0].stageId).toBe('01');
    expect(graph.nodes[0].relatedStageIds).toEqual(['01', '02']);

    const legacyGraph = adaptGraph({ edges: [{ id: 'legacy', source: 'a', target: 'b', time: T('10') }] });
    expect(legacyGraph.edges[0].timestamp).toBe(T('10'));

    const normalizedEvent = adaptEvent({
      id: 'event-1',
      sourceType: 'AUTH',
      eventType: 'LOGIN_FAILED',
      raw: 'AUTH raw log line',
      timestamp: T('05'),
    }, 'live-1');
    expect(normalizedEvent.title).toBe('LOGIN_FAILED');
    expect(normalizedEvent.description).toBe('AUTH raw log line');
    expect(normalizedEvent.source).toBe('AUTH');
    expect(normalizedEvent.incidentId).toBeNull();

    const noScore = adaptIncidentDetail({
      id: 'I-none',
      riskScore: 42,
      scoreBreakdown: { severityWeight: 0.75, anomalyScore: 0.7, anomalyFactor: 0.85, assetCriticality: 0.6, stageMultiplier: 1.1, riskScore: 42, anomalySource: 'NONE' },
    });
    expect(noScore.risk.inputs.anomalyScore.value).toBeNull();
    expect(noScore.risk.neutralAnomalyInput).toBe(0.7);

    await getEvents({ runId: 'live-1', from: '2026-12-18', to: '2026-12-18', sortOrder: 'newest' });
    const eventCall = calls.filter((call) => call.path === '/events').at(-1);
    expect(eventCall.search.get('from')).toBe('2026-12-18');
    expect(eventCall.search.get('to')).toBe('2026-12-18');
    expect(eventCall.search.get('sortOrder')).toBe('newest');
  });

  it('shows an API error when primary incident detail fails instead of reporting missing stages', async () => {
    failedPaths.set('/incidents/I1', 'incident detail offline');
    const { default: App } = await import('../App.jsx');
    render(<App />);

    expect(await screen.findByText('Incident detail could not be loaded')).toBeTruthy();
    expect(screen.getByText(/incident detail offline/)).toBeTruthy();
    expect(screen.queryByText('No stage data was reported by the API for this incident.')).toBeNull();
  });

  it('shows a neutral selected incident label when all risk scores are missing', async () => {
    responseOverrides.set('/incidents', backend['/incidents'].map((incident) => ({ ...incident, riskScore: null })));
    responseOverrides.set('/incidents/I1', { ...backend['/incidents/I1'], riskScore: null });
    const { default: App } = await import('../App.jsx');
    render(<App />);

    expect(await screen.findByText('SELECTED INCIDENT · RISK UNAVAILABLE · I1')).toBeTruthy();
    expect(screen.getByText('Unavailable risk score')).toBeTruthy();
    expect(screen.queryByText('HIGHEST-RISK INCIDENT · I1')).toBeNull();
  });

  it('does not call an untimestamped API risk sample a mock sample', async () => {
    responseOverrides.set('/runs/live-1/risk-samples', [
      { runId: 'live-1', riskScore: 82, anomalySource: 'ML', incidentCount: 1 },
    ]);
    const { default: App } = await import('../App.jsx');
    render(<App />);

    await waitFor(() => expect(document.querySelector('.timeline .chart-point title')?.textContent).toContain('Timestamp unavailable · incident risk 82/100'));
    expect(document.querySelector('.timeline .chart-point title')?.textContent).not.toContain('Mock sample');
  });

  it('shows a single persisted risk sample as a point without filling a triangle', async () => {
    const { default: App } = await import('../App.jsx');
    render(<App />);

    await waitFor(() => expect(document.querySelectorAll('.timeline .chart-point')).toHaveLength(1));
    const chart = document.querySelector('.timeline');
    expect(chart.querySelector('.chart-area')).toBeNull();
    expect(chart.querySelector('.chart-line')).toBeNull();
    expect(chart.querySelector('.chart-point title').textContent).toContain(`${T('31')} · incident risk 96/100`);
  });

  it('orders dated risk samples and draws a smooth path only through available scores', async () => {
    responseOverrides.set('/runs/live-1/risk-samples', [
      { runId: 'live-1', observedAt: T('30'), riskScore: 90, anomalySource: 'ISOLATION_FOREST', incidentCount: 1 },
      { runId: 'live-1', observedAt: T('10'), riskScore: 20, anomalySource: 'ISOLATION_FOREST', incidentCount: 1 },
      { runId: 'live-1', observedAt: T('20'), riskScore: null, anomalySource: 'ISOLATION_FOREST', incidentCount: 1 },
      { runId: 'live-1', observedAt: T('40'), riskScore: 70, anomalySource: 'ISOLATION_FOREST', incidentCount: 1 },
    ]);
    const { default: App } = await import('../App.jsx');
    render(<App />);

    await waitFor(() => expect(document.querySelectorAll('.timeline .chart-point')).toHaveLength(3));
    const chart = document.querySelector('.timeline');
    const titles = [...chart.querySelectorAll('.chart-point title')].map((title) => title.textContent);
    const positions = [...chart.querySelectorAll('.chart-point')].map((point) => Number(point.getAttribute('cx')));
    const path = chart.querySelector('.chart-line')?.getAttribute('d');

    expect(titles.map((title) => title.split(' · ')[0])).toEqual([T('10'), T('30'), T('40')]);
    expect(positions[0]).toBeLessThan(positions[1]);
    expect(positions[1]).toBeLessThan(positions[2]);
    expect(titles.some((title) => title.includes('incident risk null/100'))).toBe(false);
    expect(chart.querySelector('.chart-area')).toBeNull();
    expect(path.match(/ C /g)).toHaveLength(2);
  });

  it('includes risk samples in data-mode detection', async () => {
    const { getDataModeLabel } = await import('../App.jsx');
    expect(getDataModeLabel([])).toBe('API DATA');
    expect(getDataModeLabel(['riskSamples'])).toBe('MIXED DATA');
    expect(getDataModeLabel(['runs', 'stats', 'alerts', 'incidents', 'events', 'incident', 'graph', 'riskSamples'])).toBe('DEMO DATA');
  });

  it('refreshes the selected run while preserving it, and retains visible data if run-list refresh fails', async () => {
    const { default: App } = await import('../App.jsx');
    const user = userEvent.setup();
    render(<App />);
    await screen.findAllByText('Events ingested');

    runListResponses.set(2, [
      { runId: 'newer-run', events: 3, skipped: 0, alerts: 0, incidents: 0, firstSeen: T('40'), lastSeen: T('41'), ingestedAt: T('42') },
      ...backend['/runs'],
    ]);
    const statsCallsBeforeRefresh = calls.filter((call) => call.path === '/stats').length;
    await user.click(screen.getByRole('button', { name: 'Refresh data' }));
    await waitFor(() => expect(calls.filter((call) => call.path === '/runs')).toHaveLength(2));
    await waitFor(() => expect(calls.filter((call) => call.path === '/stats')).toHaveLength(statsCallsBeforeRefresh + 1));
    expect(screen.getByLabelText('Select run').value).toBe('live-1');
    expect([...screen.getByLabelText('Select run').options].map((option) => option.value)).toContain('newer-run');

    runListFailureAt = 3;
    await user.click(screen.getByRole('button', { name: 'Refresh data' }));
    expect(await screen.findByText('Run list refresh failed')).toBeTruthy();
    expect(screen.getByText(/Existing dashboard data remains visible/)).toBeTruthy();
    expect(screen.getAllByText('Live incident').length).toBeGreaterThan(0);
  });

  it('keeps the DEMO DATA label and mock sample provenance in explicit mock mode', async () => {
    vi.stubEnv('VITE_USE_MOCK', 'true');
    vi.resetModules();
    const { default: App } = await import('../App.jsx');
    render(<App />);

    expect(await screen.findByText('DEMO DATA')).toBeTruthy();
    await waitFor(() => expect(document.querySelector('.timeline .chart-point title')?.textContent).toContain('Mock sample'));
  });

  it('shows a readable error with Retry when the API is down', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ message: 'database offline' }), { status: 500 })));
    const { default: App } = await import('../App.jsx');
    render(<App />);
    expect(await screen.findByText('Dashboard data is unavailable')).toBeTruthy();
    expect(screen.getByText('database offline (HTTP 500)')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeTruthy();
    expect(screen.queryByText('DEMO DATA')).toBeNull();
  });

  it('shows a distinct empty state when the API has no runs', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('[]', { status: 200 })));
    const { default: App } = await import('../App.jsx');
    render(<App />);
    expect(await screen.findByText('No runs available')).toBeTruthy();
    expect(screen.queryByText('Loading dashboard data')).toBeNull();
  });
});
