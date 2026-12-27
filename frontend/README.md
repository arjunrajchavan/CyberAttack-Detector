> **v1.1** — API-ready clone. See API_GUIDE.md and CHANGELOG.md. UI/UX and layout are unchanged.

# Sentinel SOC (React + JavaScript)
npm ci && npm run dev
Stack: React 18, Vite, motion, lucide-react. Data lives in `src/data/mockData.js` (demonstration data only).

## API configuration

The frontend uses the centralized client in `src/api/client.js`. Real API mode is the default.
For local development, create `.env.local` in this directory (it is ignored by Git) and restart Vite:

```env
VITE_USE_MOCK=false
VITE_API_BASE=http://localhost:8080/api/v1
```

Set `VITE_USE_MOCK=true` only to opt into the bundled demo fixtures. Mixed mode
is also available by enabling mock mode and listing real operation names
(`runs,riskSamples,stats,alerts,incidents,incident,graph,events,patchIncident,approveAction`)
in `VITE_REAL_ENDPOINTS`. Real-mode requests go through the centralized API
client; API errors are reported explicitly and never fall back to mock responses.

The backend event query supports `runId`, `q`, `sourceType`, `from`, `to`,
`sortOrder`, `page`, and `size`. Date bounds are inclusive UTC calendar dates;
`sortOrder` accepts `oldest` or `newest`. These filters run on the backend
before pagination. Severity, stage, and incident filters are not supported by
the current event data contract and remain limited to the currently loaded API
page.

The backend routes include `/runs`, `/runs/{runId}/risk-samples`, `/stats`,
`/alerts`, `/incidents`, `/incidents/{id}`, `/incidents/{id}/graph`, and
`/events`, plus `PATCH /incidents/{id}` and
`POST /incidents/{id}/actions/{actionId}/approve`. Risk samples are persisted
after batch assessments and are not backfilled for existing runs. Mock action
responses are marked `demoOnly` and are not persisted or executed.
