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
Values in this example illustrate the response shape; they are not measured model results.
```json
{
  "scoringMethod": "ISOLATION_FOREST",
  "topFeaturesSource": "ROBUST_BASELINE",
  "results": [
    {
      "entity": "jdoe",
      "windowStart": "2026-12-09T01:00:00Z",
      "score": 0.97,
      "baselineScore": 1.0,
      "topFeatures": [
        {"name": "distinctHosts", "observed": 4, "baseline": 1.2},
        {"name": "dbRowsTotal", "observed": 18400, "baseline": 60}
      ]
    }
  ]
}
```

All eight feature values are required, finite numbers. `windowStart` must be a timezone-aware ISO-8601 timestamp.

### GET /health
```json
{
  "status": "ok",
  "modelVersion": "1",
  "modelLoaded": true
}
```

## Model Details

- **Scoring algorithm**: The loaded scaler output is passed to the saved Isolation Forest's `score_samples`.
- **Direction**: `score_samples` returns lower values for more abnormal observations.
- **0–1 score**: A threshold-relative anomaly index, not a probability. With the fitted decision offset `o` and raw score `r`, `score = clamp((o - r) / (o + 1), 0, 1)`. The offset is learned by the Isolation Forest from its configured contamination; `score` is zero on the inlier side and increases into the anomalous side of the `[-1, 0]` score range.
- **Baseline comparison**: `baselineScore` and `topFeatures` use robust per-entity/global median and MAD calculations. They explain feature deviations and are not Isolation Forest feature attributions.
- **Training**: Benign windows only, temporal 60/20/20 split. Cloud events are skipped by both the offline extractor and runtime feature builder because the eight-feature schema has no cloud-specific signals.
- **Feature definitions**: `distinctSrcIps` counts AUTH source IPs and WEB client IPs; endpoint hosts contribute only to `distinctHosts`.
- **Features**: 8 behavioral features per entity per 1-hour window
- **Baselines**: Per-entity median/MAD, global fallback for unknown entities
- The legacy `calibration.joblib` scalar has no documented producer or meaning and is not loaded or used.

## Files
- `app.py` - FastAPI application
- `model.py` - ThreatTraceModel class with scoring logic
- `features.py` - Feature extraction from log lines
- `train.py` - Training script with hold-out evaluation
- `evaluate.py` - Test set evaluation
- `test_features.py`, `test_app.py` - Pytest coverage for features, scoring, provenance, and input validation
- `requirements.txt` - Pinned dependencies
- `Dockerfile` - Container image
- `model/` - Bundled runtime artifacts: `isolation_forest.joblib`, `scaler.joblib`, and `baselines.joblib`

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