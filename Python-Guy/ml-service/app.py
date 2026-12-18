#!/usr/bin/env python3
"""
ThreatTrace ML Service - FastAPI Application
Provides /health and /score endpoints for anomaly detection.
"""

import os
import sys
from datetime import datetime
from typing import List, Dict, Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from model import ThreatTraceModel

app = FastAPI(title="ThreatTrace ML Service", version="1.0.0")

# Global model instance
model: Optional[ThreatTraceModel] = None
model_version = "1"

class FeatureSet(BaseModel):
    failedLogins: float = 0.0
    successLogins: float = 0.0
    failedRatio: float = 0.0
    distinctHosts: float = 0.0
    distinctSrcIps: float = 0.0
    dbRowsTotal: float = 0.0
    web404Count: float = 0.0
    offHours: float = 0.0

class ScoreRequestItem(BaseModel):
    entity: str
    windowStart: str  # ISO 8601 UTC
    features: FeatureSet

class ScoreRequest(BaseModel):
    items: List[ScoreRequestItem]

class TopFeature(BaseModel):
    name: str
    observed: float
    baseline: float

class ScoreResult(BaseModel):
    entity: str
    windowStart: str
    score: float
    topFeatures: List[TopFeature]

class ScoreResponse(BaseModel):
    results: List[ScoreResult]

class HealthResponse(BaseModel):
    status: str
    modelVersion: str
    modelLoaded: bool

@app.on_event("startup")
async def load_model():
    """Load the trained model on startup."""
    global model
    model = ThreatTraceModel()
    model.load("model")
    if not model.is_loaded:
        print("WARNING: Model not loaded. /score will return 503.")

@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint."""
    return HealthResponse(
        status="ok" if model and model.is_loaded else "degraded",
        modelVersion=model_version,
        modelLoaded=model.is_loaded if model else False
    )

@app.post("/score", response_model=ScoreResponse)
async def score(request: ScoreRequest):
    """
    Score a batch of entity-windows for anomaly detection.
    Returns anomaly scores and top contributing features.
    """
    if not model or not model.is_loaded:
        raise HTTPException(
            status_code=503,
            detail={"message": "Model not loaded. Train the model first."}
        )

    # Convert request items to format expected by model
    items = []
    for item in request.items:
        items.append({
            "entity": item.entity,
            "windowStart": item.windowStart,
            "features": item.features.model_dump()
        })

    # Batch score
    results = model.batch_score(items)

    # Convert to response format
    response_results = []
    for r in results:
        top_features = [
            TopFeature(name=tf["name"], observed=tf["observed"], baseline=tf["baseline"])
            for tf in r.get("topFeatures", [])
        ]
        response_results.append(ScoreResult(
            entity=r["entity"],
            windowStart=r["windowStart"],
            score=r["score"],
            topFeatures=top_features
        ))

    return ScoreResponse(results=response_results)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)