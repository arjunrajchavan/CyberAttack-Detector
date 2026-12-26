# Sentinel SOC / ThreatTrace — Project Structure

This document describes the complete repository layout of the **Sentinel SOC / ThreatTrace**
security-operations project. The workspace root is the `sentinel/` directory, which holds three
independent sub-projects plus supporting documentation.

## Repository layout

```text
sentinel/
├── README.md                         # Workspace overview, run and test instructions
├── .gitignore                        # Root ignore rules (env files, build output, DB state)
│
├── sentinel-soc-v2/                  # React + Vite frontend (Sentinel SOC UI)
├── ThreatTrace-Backend-Complete/
│   └── backend/                      # Spring Boot REST API (ThreatTrace backend)
└── CyberAttack-Detector-main (2)/
    └── CyberAttack-Detector-main/
        └── Python-Guy/
            ├── ml-service/           # FastAPI anomaly-scoring service
            └── simulator/            # Attack-scenario simulator and training-data generator
```

The frontend calls the Java backend at `http://localhost:8080/api/v1`. The backend sends scoring
requests to the Python service at `http://localhost:8000/score`, and retains a fallback scorer for
periods when the ML service is unavailable.

---

## 1. Frontend — `sentinel-soc-v2/`

React 18 + Vite 5 single-page SOC dashboard. Tests run with Vitest (jsdom) and Testing Library.

```text
sentinel-soc-v2/
├── index.html                        # Vite entry HTML
├── package.json                      # Scripts: dev, build, preview, test
├── package-lock.json
├── vite.config.js                    # Vite + Vitest config (jsdom, setup file)
├── .env.example                      # Documented frontend settings (VITE_API_BASE, VITE_USE_MOCK)
├── .env.local                        # Local env (gitignored): points at http://localhost:8080/api/v1
├── .gitignore
├── README.md                         # Frontend-specific documentation
├── API_GUIDE.md                      # Backend API contract guide for the UI
├── CHANGELOG.md                      # Version history
└── src/
    ├── main.jsx                      # React entry point
    ├── App.jsx                       # Root application component
    ├── App.css                       # Layout styles
    ├── AppShell.css                  # Shell/navigation styles
    ├── CyberpunkTheme.css            # Theme styling
    ├── api/
    │   └── client.js                 # API client (real backend vs. mock mode)
    ├── components/
    │   ├── ErrorBoundary.jsx         # Error boundary wrapper
    │   ├── IncidentDetailPage.jsx    # Incident detail view
    │   ├── IncidentDetailPage.css
    │   ├── IncidentHistoryPage.jsx   # Incident history view
    │   ├── IncidentHistoryPage.css
    │   ├── LogExplorerPage.jsx       # Log/event explorer view
    │   ├── LogExplorerPage.css
    │   ├── ParticleTopology.jsx      # Particle network visualization
    │   ├── ParticleTopology.css
    │   └── ParticleTopologyScene.jsx # Three.js scene for the particle topology
    ├── data/
    │   └── mockData.js               # Bundled demo data (VITE_USE_MOCK=true)
    ├── hooks/
    │   └── useModalA11y.js           # Accessibility helper for modals
    ├── lib/
    │   ├── format.js                 # Formatting utilities
    │   ├── math.js                   # Math/statistics utilities
    │   ├── overview.js               # Overview aggregations
    │   └── search.js                 # Log-search utilities
    └── __tests__/
        ├── setup.js                  # Vitest setup (Testing Library)
        ├── api-config.test.js        # API configuration tests
        ├── app.mock.test.jsx         # App tests with demo data
        ├── app.real-api.test.jsx     # App tests with the real API adapter
        └── lib.test.js               # Library/utility tests
```

---

## 2. Backend — `ThreatTrace-Backend-Complete/backend/`

Spring Boot REST API (Java 17) with a local file-based H2 database under `backend/data/`.

```text
ThreatTrace-Backend-Complete/
└── backend/
    ├── pom.xml                       # Maven build file
    ├── mvnw                          # Maven wrapper (Unix)
    ├── mvnw.cmd                      # Maven wrapper (Windows)
    ├── Dockerfile
    ├── docker-compose.yml
    ├── .dockerignore
    ├── .gitattributes
    ├── .gitignore
    ├── HELP.md                       # Spring Boot generated help
    ├── README.md                     # Backend-specific documentation
    ├── data/                         # Runtime H2 database (gitignored)
    │   ├── threattrace.mv.db
    │   └── threattrace.trace.db
    └── src/
        ├── main/
        │   ├── java/com/threattrace/backend/
        │   │   ├── BackendApplication.java        # Spring Boot entry point
        │   │   ├── common/
        │   │   │   └── GlobalExceptionHandler.java
        │   │   ├── config/
        │   │   │   └── CorsConfig.java            # CORS configuration
        │   │   ├── correlation/                   # Incident correlation
        │   │   │   ├── entity/
        │   │   │   │   ├── Incident.java
        │   │   │   │   └── IncidentAlert.java
        │   │   │   ├── repository/
        │   │   │   │   ├── IncidentAlertRepository.java
        │   │   │   │   └── IncidentRepository.java
        │   │   │   └── service/
        │   │   │       └── CorrelationService.java
        │   │   ├── detection/                     # Alert/rule detection
        │   │   │   ├── controller/
        │   │   │   │   └── AlertController.java
        │   │   │   ├── dto/
        │   │   │   │   └── AlertResponse.java
        │   │   │   ├── entity/
        │   │   │   │   └── Alert.java
        │   │   │   ├── repository/
        │   │   │   │   └── AlertRepository.java
        │   │   │   └── service/
        │   │   │       └── RuleEngine.java
        │   │   ├── incident/                      # Incident management
        │   │   │   ├── controller/
        │   │   │   │   └── IncidentController.java
        │   │   │   ├── dto/
        │   │   │   │   ├── ActionItem.java
        │   │   │   │   ├── GraphResponse.java
        │   │   │   │   ├── IncidentDetail.java
        │   │   │   │   ├── IncidentSummary.java
        │   │   │   │   ├── IncidentUpdateRequest.java
        │   │   │   │   └── TimelineEntry.java
        │   │   │   └── service/
        │   │   │       └── IncidentService.java
        │   │   ├── ingestion/                     # Run and event ingestion
        │   │   │   ├── controller/
        │   │   │   │   ├── EventController.java
        │   │   │   │   └── IngestionController.java
        │   │   │   ├── dto/
        │   │   │   │   ├── EventPage.java
        │   │   │   │   ├── IngestEventRequest.java
        │   │   │   │   ├── RawLogBatchRequest.java
        │   │   │   │   └── RawLogRequest.java
        │   │   │   ├── entity/
        │   │   │   │   └── SecurityEvent.java
        │   │   │   ├── repository/
        │   │   │   │   └── SecurityEventRepository.java
        │   │   │   └── service/
        │   │   │       ├── EventSearchService.java
        │   │   │       └── IngestionService.java
        │   │   ├── ml/                            # ML scoring integration
        │   │   │   ├── AnomalyResult.java
        │   │   │   ├── AnomalyService.java
        │   │   │   ├── EntityWindow.java
        │   │   │   ├── FallbackScorer.java
        │   │   │   ├── FeatureBuilder.java
        │   │   │   ├── MiniJson.java
        │   │   │   ├── ScoredWindow.java
        │   │   │   └── ScoringClient.java
        │   │   ├── normalizer/                    # Log parsing/normalization
        │   │   │   ├── parser/
        │   │   │   │   ├── AuthLogParser.java
        │   │   │   │   ├── CloudLogParser.java
        │   │   │   │   ├── DatabaseLogParser.java
        │   │   │   │   ├── EndpointLogParser.java
        │   │   │   │   ├── LogParser.java
        │   │   │   │   ├── SimulatorLogParser.java
        │   │   │   │   └── WebLogParser.java
        │   │   │   └── service/
        │   │   │       └── NormalizerService.java
        │   │   ├── response/                      # Automated response/actions
        │   │   │   ├── controller/
        │   │   │   │   └── ActionController.java
        │   │   │   ├── entity/
        │   │   │   │   └── IncidentAction.java
        │   │   │   ├── repository/
        │   │   │   │   └── IncidentActionRepository.java
        │   │   │   └── service/
        │   │   │       ├── ActionRecommender.java
        │   │   │       └── ActionService.java
        │   │   ├── run/                           # Run lifecycle and risk samples
        │   │   │   ├── controller/
        │   │   │   │   └── RunController.java
        │   │   │   ├── dto/
        │   │   │   │   ├── RiskSampleResponse.java
        │   │   │   │   └── RunSummary.java
        │   │   │   ├── entity/
        │   │   │   │   ├── IngestRun.java
        │   │   │   │   └── RunRiskSample.java
        │   │   │   ├── repository/
        │   │   │   │   ├── IngestRunRepository.java
        │   │   │   │   └── RunRiskSampleRepository.java
        │   │   │   └── service/
        │   │   │       └── RunService.java
        │   │   └── stats/                         # Dashboard statistics
        │   │       ├── controller/
        │   │       │   └── StatsController.java
        │   │       ├── dto/
        │   │       │   └── StatsResponse.java
        │   │       └── service/
        │   │           └── StatsService.java
        │   └── resources/
        │       ├── application.properties         # Backend configuration
        │       ├── static/                        # Static assets (if any)
        │       └── templates/                     # Server templates (if any)
        └── test/
            ├── java/com/threattrace/backend/
            │   ├── BackendApplicationTests.java
            │   ├── EndToEndTest.java             # Full pipeline end-to-end test
            │   ├── correlation/service/
            │   │   └── CorrelationServiceTest.java
            │   ├── detection/service/
            │   │   └── RuleEngineTest.java
            │   ├── incident/service/
            │   │   └── IncidentServiceTest.java
            │   ├── ml/
            │   │   ├── AnomalyServiceTest.java
            │   │   ├── FallbackScorerTest.java
            │   │   ├── FeatureBuilderTest.java
            │   │   ├── MiniJsonTest.java
            │   │   └── ScoringClientTest.java
            │   ├── normalizer/service/
            │   │   └── NormalizerServiceTest.java
            │   ├── response/service/
            │   │   └── ActionRecommenderTest.java
            │   └── support/
            │       └── Fixtures.java             # Shared test fixtures
            └── resources/
                └── demo-run.txt                  # Sample run used by end-to-end tests
```

---

## 3. ML Service — `CyberAttack-Detector-main (2)/CyberAttack-Detector-main/Python-Guy/ml-service/`

FastAPI anomaly-scoring service (Python 3.12) that loads its saved model, scaler, and baselines
from its `model/` directory at startup. Exposes `GET /health` and `POST /score`.

```text
CyberAttack-Detector-main (2)/
└── CyberAttack-Detector-main/
    ├── README.md                     # Detector-project overview
    └── Python-Guy/
        ├── docs/
        │   └── features.md           # Feature-extraction documentation
        ├── ml-service/
        │   ├── app.py                # FastAPI application (health + score endpoints)
        │   ├── features.py           # Log parsing and feature extraction (8 features)
        │   ├── model.py              # Isolation-forest model wrapper and scoring
        │   ├── train.py              # Model training script
        │   ├── evaluate.py           # Model evaluation script
        │   ├── test_app.py           # API contract tests (Pydantic validation)
        │   ├── test_features.py      # Feature extraction + model scoring tests
        │   ├── requirements.txt      # Python dependencies
        │   ├── Dockerfile            # Container definition
        │   ├── README.md             # Service-specific documentation
        │   ├── python                # Marker file (0 bytes)
        │   └── model/                # Saved model artifacts (retained in VCS)
        │       ├── isolation_forest.joblib
        │       ├── scaler.joblib
        │       ├── baselines.joblib
        │       └── calibration.joblib
        └── simulator/
            ├── attack_scenario.py    # Attack scenario definitions
            ├── build_run.py          # Generates run.json ground-truth data
            ├── generate_benign.py    # Generates benign baseline data
            ├── replay.py             # Replays a run through the service
            └── data/
                ├── attack.txt        # Attack log samples
                ├── benign.txt        # Benign log samples
                ├── run.json          # Generated ground-truth run (JSONL)
                ├── run.txt           # Combined run logs
                └── sample_200.txt    # Sample log set
```

---

## Test summary

| Component          | Test command                              | Tests |
| ------------------ | ----------------------------------------- | ----- |
| Frontend           | `npm test` (in `sentinel-soc-v2`)         | 30    |
| Frontend build     | `npm run build` (in `sentinel-soc-v2`)    | —     |
| Backend            | `.\mvnw.cmd test` (in `backend`)          | 69    |
| ML service         | `python -m pytest test_features.py test_app.py -v` | 36    |

All components pass (135 total tests) and the frontend production build succeeds.
