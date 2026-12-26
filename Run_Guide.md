# Sentinel SOC / ThreatTrace — Run Guide

This file provides the complete setup and run instructions for the Sentinel SOC / ThreatTrace project
on any user's PC. Follow the steps below to get all three components running.

## Prerequisites

- **Node.js and npm** (v18 or newer recommended)
- **Java 17** (JDK 17, with `mvnw` wrapper included in the project)
- **Python 3.11 or newer** (the project uses Python 3.12; tested on 3.12.10)
- **Git** (for cloning/fetching if starting from scratch)

## 1. Project Structure

The workspace at `C:\Users\Admin\Downloads\sentinel\` contains three sub-projects:

```
sentinel/
├── sentinel-soc-v2/          # React + Vite frontend
├── ThreatTrace-Backend-Complete/
│   └── backend/              # Spring Boot REST API
└── CyberAttack-Detector-main (2)/
    └── CyberAttack-Detector-main/
        └── Python-Guy/
            ├── ml-service/   # FastAPI anomaly-scoring service
            └── simulator/    # Attack-scenario simulator
```

## 2. Setup Instructions

### A. Frontend — `sentinel-soc-v2/`

```powershell
# From the workspace root (sentinel/)
Set-Location 'sentinel-soc-v2'

# Install Node.js dependencies
npm ci

# Configure the API base URL (required for real API mode)
# The default points at http://localhost:8080/api/v1
$env:VITE_API_BASE = 'http://localhost:8080/api/v1'

# Optional: use bundled demo data instead of live API
# $env:VITE_USE_MOCK = 'true'

# Start the dev server
npm run dev
# Vite will be available at http://localhost:5173 (or http://localhost:3000 if port is taken)
```

### B. Backend — `ThreatTrace-Backend-Complete/backend/`

```powershell
# From the workspace root (sentinel/)
Set-Location 'ThreatTrace-Backend-Complete\backend'

# Start the Spring Boot application using the included Maven wrapper
# This will use the local H2 database (runtime data under backend/data/)
.\mvnw.cmd spring-boot:run
# The API will be available at http://localhost:8080/api/v1
# H2 console (optional): http://localhost:8080/h2-console ( JDBC URL: jdbc:h2:file:./data/threattrace )
```

### C. ML Service — `CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service/`

```powershell
# From the workspace root (sentinel/)
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'

# Create and activate a Python virtual environment
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install Python dependencies
python -m pip install -r requirements.txt

# Start the FastAPI service
# This loads the model from the model/ directory at startup
python -m uvicorn app:app --host 127.0.0.1 --port 8000
# The service will be available at http://127.0.0.1:8000
# Health check: GET /health
# Scoring endpoint: POST /score
```

## 3. Running the Complete Project

Start all three services in separate terminal windows (PowerShell recommended):

```powershell
# Terminal 1 — ML Service (scoring)
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000

# Terminal 2 — Backend (API)
Set-Location 'ThreatTrace-Backend-Complete\backend'
.\mvnw.cmd spring-boot:run

# Terminal 3 — Frontend (UI)
Set-Location 'sentinel-soc-v2'
npm ci
$env:VITE_USE_MOCK = 'false'
$env:VITE_API_BASE = 'http://localhost:8080/api/v1'
npm run dev
```

Once all three are running:

- **Frontend**: Open http://localhost:5173 (or the Vite-provided URL)
- **Backend API**: http://localhost:8080/api/v1
- **ML Service**: http://127.0.0.1:8000

## 4. Testing

From the workspace root, run each component's test suite:

```powershell
# Frontend tests (in sentinel-soc-v2)
Set-Location 'sentinel-soc-v2'
npm test          # runs vitest (30 tests)

# Backend tests (in ThreatTrace-Backend-Complete/backend)
Set-Location 'ThreatTrace-Backend-Complete\backend'
.\mvnw.cmd test   # runs 69 unit tests

# ML service tests (in CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service)
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'
python -m pytest test_features.py test_app.py -v  # runs 36 tests
```

## 5. Building the Frontend (Production)

```powershell
Set-Location 'sentinel-soc-v2'
npm run build     # Vite production build (outputs to dist/)
```

## 6. Important Notes

- **H2 Database**: The backend uses a local file-based H2 database under `ThreatTrace-Backend-Complete/backend/data/`. This directory is excluded from version control (see `.gitignore`). Runtime data (tables, runs, events) is stored there. The H2 console is available at `http://localhost:8080/h2-console` if needed.

- **Environment files**: 
  - `sentinel-soc-v2/.env.local` — Local env (gitignored); points at `http://localhost:8080/api/v1`
  - `sentinel-soc-v2/.env.example` — Documented frontend settings (`VITE_API_BASE`, `VITE_USE_MOCK`)
  - Do not edit `.env` or `.env.local` directly; use PowerShell env var assignment as shown above.

- **Model artifacts**: The ML service `model/` directory (isolation_forest.joblib, scaler.joblib, baselines.joblib, calibration.joblib) is retained in version control. Do not exclude from git.

- **ML service unavailable**: The backend has a fallback scorer. If the ML service is down (e.g., connection refused, 503), the backend automatically uses the fallback scorer and logs a warning.

- **Real API mode default**: The frontend defaults to real API mode (`VITE_USE_MOCK=false`). Set `VITE_USE_MOCK=true` to use bundled demo data instead of calling the backend.

- **Frontend port**: Vite defaults to port 5173. If that port is in use, Vite will tell you the actual port (e.g., 5174).

- **CORS**: The backend CORS configuration (`CorsConfig.java`) is set to allow the frontend dev origin. No manual CORS setup is needed in development.

## 7. Sample Data & Simulator

The Python simulator can generate test data:

```powershell
# From the ML service directory
Set-Location 'CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service'

# Generate attack and benign log data (creates data/run.json, data/run.txt, etc.)
python -m simulator.build_run

# Or generate only benign data
python -m simulator.generate_benign
```

Generated data appears under `CyberAttack-Detector-main (2)\CyberAttack-Detector-main\Python-Guy\ml-service\data/`.

## 8. Quick Verify

After starting all three services, verify the full pipeline works:

```powershell
# Check ML service health
curl http://127.0.0.1:8000/health

# Check backend is up
curl http://localhost:8080/api/v1/health  (if endpoint exists) or just verify no errors in the Maven output

# Open the frontend at http://localhost:5173 and confirm it loads without errors
```

If the frontend shows data and the backend/ML service logs indicate normal operation, the complete project is running correctly.