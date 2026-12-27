# Connecting your API

Everything lives in **`src/api/client.js`**. The UI never talks to the network or to demo data directly.

1. Copy `.env.example` to `.env.local` in the frontend directory.
2. Set `VITE_USE_MOCK=false` and `VITE_API_BASE=http://localhost:8080/api/v1`.
3. Restart `npm run dev` so Vite reloads the environment.

Real API mode is the default when `VITE_USE_MOCK` is unset. Set it to `true`
only when you want to use the bundled demo fixtures.

If your JSON field names differ, edit only the small `adapt*` functions in `client.js`; they already accept the
common alternatives (`runId`/`id`, `riskScore`/`risk`/`score`, `startedAt`/`firstSeen`, `sourceType`/`source`,
`eventTime`/`timestamp`, `{content: []}` / `{data: []}` / bare arrays, `{data: {...}}` envelopes).

## Routes (`ROUTES` in client.js)

| Call | Route | Notes |
|---|---|---|
| runs | `GET /runs` | list of runs |
| riskSamples | `GET /runs/{runId}/risk-samples` | persisted peak-incident-risk snapshots, oldest first |
| stats | `GET /stats?runId=` | counts, `topRisky`, optional `alertsByRule` |
| alerts | `GET /alerts?runId=` | alert fields plus `incidentId` from the persisted incident-alert relation |
| incidents | `GET /incidents?runId=` | list |
| incident | `GET /incidents/{id}` | `{incident, stages, timeline, attackGraph?, risk?, run?, dataWarnings?}` |
| graph | `GET /incidents/{id}/graph` | only used when the detail payload has no graph |
| events | `GET /events?runId=&page=&size=&q=&sourceType=&from=&to=&sortOrder=` | global server filters and pagination; response `{content, totalElements, totalPages, page, size, availableFilters:{sources}}` |
| patchIncident | `PATCH /incidents/{id}` | optional |
| approveAction | `POST /incidents/{id}/actions/{actionId}/approve` | optional |

Fields absent from the source remain unavailable; the adapter does not invent a risk score, status, or relationship.

## What the app does for you

* **Auth / timeouts / retries**: `VITE_API_TOKEN`, 15 s timeout, one retry of GETs on network errors and 502/503/504.
* **Errors**: a failing endpoint shows its own message with **Retry** inside the page; the header, tabs and run
  selector stay mounted. Switching runs only reloads the content area.
* **Event filters**: query text, source type, inclusive UTC dates, sorting and pagination are applied by the backend.
  Severity, stage and incident filters remain explicitly current-page-only because the event DTO has no such fields.
* **Attack chain**: stage and graph links use persisted alert IDs and backend stage IDs. The backend does not expose
  event-to-alert IDs, so the UI does not fabricate event relationships.
* **Risk timeline**: one persisted sample is recorded after each completed batch assessment. It contains the
  observation timestamp, peak incident risk, anomaly source and incident count. Existing runs are not backfilled.
* **Risk provenance**: backend `anomalySource` is `ISOLATION_FOREST` when the Python Isolation Forest result is
  verified, `FALLBACK` when the built-in scorer is used, or `NONE` when no anomaly score was produced. The ML
  `/score` response declares `scoringMethod: ISOLATION_FOREST` and
  `topFeaturesSource: ROBUST_BASELINE`. `baselineScore` and `topFeatures` are baseline-derived explanations, not
  Isolation Forest feature attributions. A neutral risk input used for `NONE` is not an anomaly score.

## Checks

`npm test` runs unit tests for the math/search/format helpers, a full click-through of the demo app, and a run
against a fake backend that uses different field names, null severities and an unknown attack stage.
