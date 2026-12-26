import pytest
from pydantic import ValidationError

from app import ScoreRequestItem, ScoreResponse


FEATURES = {
    "failedLogins": 1,
    "successLogins": 0,
    "failedRatio": 1,
    "distinctHosts": 0,
    "distinctSrcIps": 1,
    "dbRowsTotal": 0,
    "web404Count": 0,
    "offHours": 1,
}


def make_item(window_start="2026-12-09T01:00:00Z", features=None):
    return {
        "entity": "jdoe",
        "windowStart": window_start,
        "features": FEATURES if features is None else features,
    }


def test_accepts_timezone_aware_iso8601_timestamps():
    item = ScoreRequestItem.model_validate(
        make_item(window_start="2026-12-09T03:00:00+02:00"))
    assert item.windowStart.endswith("+02:00")


@pytest.mark.parametrize("value", ["not-an-iso-timeZ", "2026-12-09T01:00:00"])
def test_rejects_malformed_or_timezone_naive_timestamps(value):
    with pytest.raises(ValidationError):
        ScoreRequestItem.model_validate(make_item(window_start=value))


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_rejects_non_finite_feature_values(value):
    features = {**FEATURES, "failedLogins": value}
    with pytest.raises(ValidationError):
        ScoreRequestItem.model_validate(make_item(features=features))


@pytest.mark.parametrize("features", [{}, {"failedLogins": 1}])
def test_rejects_empty_or_incomplete_feature_vectors(features):
    with pytest.raises(ValidationError):
        ScoreRequestItem.model_validate(make_item(features=features))


def test_response_declares_inference_and_explanation_provenance():
    response = ScoreResponse.model_validate({
        "scoringMethod": "ISOLATION_FOREST",
        "topFeaturesSource": "ROBUST_BASELINE",
        "results": [{
            "entity": "jdoe",
            "windowStart": "2026-12-09T01:00:00Z",
            "score": 0.5,
            "baselineScore": 0.75,
            "topFeatures": [],
        }],
    })

    assert response.scoringMethod == "ISOLATION_FOREST"
    assert response.topFeaturesSource == "ROBUST_BASELINE"
