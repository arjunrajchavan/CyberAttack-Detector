# ThreatTrace ML Service

Python ML service for anomaly detection in security logs. Provides `/health` and `/score` endpoints.

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```
Requires Python 3.11+ (tested on 3.12). Pinned versions in `requirements.txt`.

### 2. Generate Training Data
```bash
cd ../simulator
python generate_benign.py
python attack_scenario.py
python build_run.py
```

### 3. Train Model
```bash
cd ../ml-service
python train.py
```
This trains an Isolation Forest on benign windows and saves model files to `model/`.

### 4. Start Service
```bash
python -m uvicorn app:app --port 8000
```
Service runs at `http://localhost:8000`.

### 5. Test
```bash
# Health check
curl http://localhost:8000/health

# Score an attack window
curl -X POST http://localhost:8000/score \
  -H "Content-Type: application/json" \
  -d '{"items":[{"entity":"jdoe","windowStart":"2026-12-09T01:00:00Z","features":{"failedLogins":187,"successLogins":0,"failedRatio":1.0,"distinctHosts":0,"distinctSrcIps":1,"dbRowsTotal":0,"web404Count":0,"offHours":1}}]}'
```

## API Contract

### POST /score
Request:
```json
{
  "items": [
    {
      "entity": "jdoe",
      "windowStart": "2026-12-09T01:00:00Z",
      "features": {
        "failedLogins": 0,
        "successLogins": 1,
        "failedRatio": 0.0,
        "distinctHosts": 4,
        "distinctSrcIps": 1,
        "dbRowsTotal": 18400,
        "web404Count": 0,
        "offHours": 1
      }
    }
  ]
}
```

Response:
```json
{
  "results": [
    {
      "entity": "jdoe",
      "windowStart": "2026-12-09T01:00:00Z",
      "score": 0.97,
      "topFeatures": [
        {"name": "distinctHosts", "observed": 4, "baseline": 1.2},
        {"name": "dbRowsTotal", "observed": 18400, "baseline": 60}
      ]
    }
  ]
}
```

### GET /health
```json
{
  "status": "ok",
  "modelVersion": "1",
  "modelLoaded": true
}
```

## Model Details

- **Algorithm**: Robust z-score anomaly detection (median/MAD with floors)
- **Features**: 8 behavioral features per entity per 1-hour window
- **Threshold**: Score >= 0.6 = anomalous
- **Training**: Benign windows only, temporal 60/20/20 split
- **Baselines**: Per-entity median/MAD, global fallback for unknown entities

## Files
- `app.py` - FastAPI application
- `model.py` - ThreatTraceModel class with scoring logic
- `features.py` - Feature extraction from log lines
- `train.py` - Training script with hold-out evaluation
- `evaluate.py` - Test set evaluation
- `test_features.py` - Pytest suite (21 tests)
- `requirements.txt` - Pinned dependencies
- `Dockerfile` - Container image
- `model/` - Saved model artifacts (gitignored)

## Run Tests
```bash
python -m pytest test_features.py -v
```

## Docker
```bash
docker build -t threattrace-ml .
docker run -p 8000:8000 threattrace-ml
```
Health check uses Python stdlib (no curl needed).