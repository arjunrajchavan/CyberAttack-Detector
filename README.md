# Sentinel SOC / ThreatTrace

Sentinel SOC is a security-operations dashboard backed by a Spring Boot API and
a Python FastAPI anomaly-scoring service.

## Repository layout

```text
sentinel-soc-v2/                                      React + Vite frontend
ThreatTrace-Backend-Complete/backend/                 Spring Boot REST API
CyberAttack-Detector-main (2)/CyberAttack-Detector-main/
  Python-Guy/ml-service/                              FastAPI scoring service
```

The frontend calls the Java backend. The backend sends scoring requests to the
Python service at `http://localhost:8000/score`; the backend retains its
fallback scorer for periods when ML is unavailable. The backend API defaults
to `http://localhost:8080/api/v1`.

The ML service loads its saved model, scaler, and baselines from its `model/`
directory at startup. Those model assets are retained in this project; do not
exclude the `model/` directory from version control.
The separate simulator and its generated training data are not included in the
selected ML-service folder; model retraining therefore requires those
simulator assets separately.

## Requirements

- Node.js and npm
- Java 17
- Python 3.11 or newer

## Run locally (Windows PowerShell)

Start the ML service:

```powershell
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Start the backend in another terminal:

```powershell
Set-Location 'ThreatTrace-Backend-Complete\backend'
.\mvnw.cmd spring-boot:run
```

The backend uses a local file-based H2 database under
`ThreatTrace-Backend-Complete\backend\data`. That database is runtime state
and is excluded from version control.

Start the frontend in another terminal:

```powershell
Set-Location 'sentinel-soc-v2'
npm ci
$env:VITE_USE_MOCK = 'false'
$env:VITE_API_BASE = 'http://localhost:8080/api/v1'
npm run dev
```

Real API mode is the default for the frontend. Its local `.env.local` points to
the Spring Boot API at `http://localhost:8080/api/v1`; Vite must be restarted
after changing environment values. Set `VITE_USE_MOCK=true` explicitly to opt
into the bundled demo data. Local `.env` and `.env.local` files are ignored;
`.env.example` documents the supported frontend settings.

## Tests

Run each command from the workspace root in its own terminal:

```powershell
Set-Location 'sentinel-soc-v2'
npm test
npm run build
```

```powershell
Set-Location 'ThreatTrace-Backend-Complete\backend'
.\mvnw.cmd test
```

```powershell
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'
python -m pytest test_features.py -v
```

## API areas

The backend provides run ingestion and retrieval, dashboard statistics,
events, alerts, incident details, and incident graphs. The ML service exposes
`GET /health` and `POST /score`; its request body contains an `items` array.
See the frontend and backend READMEs and API guides for service-specific
details.

## Persisted risk samples and event search

`GET /api/v1/runs/{runId}/risk-samples` returns persisted run-level risk
assessments, ordered oldest first. Each sample includes `observedAt`,
`riskScore` (which can be `null` when no incident risk was assessed),
`anomalySource`, and `incidentCount`. Existing runs are not backfilled.

`GET /api/v1/events` supports `runId`, `q`, `sourceType`, `from`, `to`,
`sortOrder`, `page`, and `size`. The date bounds are inclusive UTC calendar
dates; `sortOrder` is `oldest` or `newest`. These filters are applied by the
backend before pagination. Severity, attack-stage, and incident filters are
not supported by the current event data contract and remain limited to the
currently loaded page in the frontend.
