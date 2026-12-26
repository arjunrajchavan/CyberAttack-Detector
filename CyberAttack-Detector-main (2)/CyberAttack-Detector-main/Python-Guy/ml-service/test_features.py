#!/usr/bin/env python3
"""
Pytest tests for ThreatTrace ML Service
Verifies log format parsing, feature extraction, and model scoring.
"""

import pytest
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
import numpy as np

sys.path.insert(0, str(Path(__file__).parent))

from features import (
    parse_timestamp,
    detect_source,
    extract_entity_and_ip,
    parse_log_fields,
    compute_features_for_window,
    extract_features_from_run_json,
    prepare_training_data,
    FEATURE_NAMES
)
from model import ThreatTraceModel


class TestLogParsing:
    """Tests for parsing log lines without source prefix."""

    def test_parse_auth_timestamp(self):
        line = '2026-12-09T01:41:07Z vpn-gw sshd[123]: Accepted password for alice from 10.0.1.10 port 22222 ssh2'
        ts = parse_timestamp(line)
        assert ts.year == 2026
        assert ts.month == 12
        assert ts.day == 9
        assert ts.hour == 1
        assert ts.minute == 41

    def test_parse_web_timestamp(self):
        line = '203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"'
        ts = parse_timestamp(line)
        assert ts.year == 2026
        assert ts.month == 12
        assert ts.day == 9
        assert ts.hour == 1
        assert ts.minute == 12

    def test_parse_web_timestamp_respects_offset(self):
        line = '203.0.113.45 - - [09/Dec/2026:03:12:05 +0200] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"'
        ts = parse_timestamp(line)
        assert ts.astimezone(timezone.utc).hour == 1

    def test_parse_database_timestamp(self):
        line = '2026-12-09 03:30:12 DB_USER=jdoe QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400'
        ts = parse_timestamp(line)
        assert ts.year == 2026
        assert ts.month == 12
        assert ts.day == 9
        assert ts.hour == 3
        assert ts.minute == 30

    def test_detect_source(self):
        assert detect_source('2026-12-09T01:41:07Z vpn-gw sshd[123]: ...') == 'AUTH'
        assert detect_source('203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] "GET ..."') == 'WEB'
        assert detect_source('2026-12-09 03:30:12 DB_USER=jdoe ...') == 'DATABASE'
        assert detect_source('2026-12-09 02:55:10 HOST=db-01 USER=jdoe ...') == 'ENDPOINT'
        assert detect_source('2026-12-09 02:21:44 CLOUD_USER=jdoe ...') == 'CLOUD'

    def test_extract_entity_auth(self):
        line = '2026-12-09T01:41:07Z vpn-gw sshd[123]: Failed password for jdoe from 203.0.113.45 port 22222 ssh2'
        entity, ip = extract_entity_and_ip(line)
        assert entity == 'jdoe'
        assert ip == '203.0.113.45'

    def test_extract_entity_web(self):
        line = '203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"'
        entity, ip = extract_entity_and_ip(line)
        assert entity == '203.0.113.45'
        assert ip == '203.0.113.45'

    def test_extract_entity_database(self):
        line = '2026-12-09 03:30:12 DB_USER=jdoe QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400'
        entity, ip = extract_entity_and_ip(line)
        assert entity == 'jdoe'
        assert ip is None

    def test_parse_log_fields_web_status(self):
        line = '203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"'
        fields = parse_log_fields(line)
        assert fields['source'] == 'WEB'
        assert fields['statusCode'] == 404

    def test_parse_log_fields_auth_outcome(self):
        line = '2026-12-09T01:41:07Z vpn-gw sshd[123]: Failed password for jdoe from 203.0.113.45 port 22222 ssh2'
        fields = parse_log_fields(line)
        assert fields['source'] == 'AUTH'
        assert fields['outcome'] == 'FAILED'

        line2 = '2026-12-09T02:03:45Z vpn-gw sshd[201]: Accepted password for jdoe from 203.0.113.45 port 44444 ssh2'
        fields2 = parse_log_fields(line2)
        assert fields2['outcome'] == 'SUCCESS'


class TestFeatureExtraction:
    """Tests for computing the 8 features."""

    def test_normal_window_features(self):
        logs = [
            '2026-12-09T09:15:23Z vpn-gw sshd[123]: Accepted password for alice from 10.0.1.10 port 22222 ssh2',
            '2026-12-09T09:20:45Z vpn-gw sshd[124]: Accepted password for alice from 10.0.1.10 port 22223 ssh2',
            '10.0.1.10 - - [09/Dec/2026:09:25:10 +0000] "GET /dashboard HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
            '10.0.1.10 - - [09/Dec/2026:09:30:00 +0000] "GET /api/users HTTP/1.1" 200 5678 "-" "Mozilla/5.0"',
            '2026-12-09 09:35:12 DB_USER=alice QUERY=SELECT * FROM customers WHERE id = ? STATUS=SUCCESS ROWS=15',
            '2026-12-09 09:40:22 HOST=web-01 USER=alice PROCESS=chrome.exe ACTION=PROCESS_START',
            '2026-12-09 09:45:33 HOST=app-02 USER=alice PROCESS=code.exe ACTION=PROCESS_START',
        ]
        from datetime import datetime, timezone
        window_start = datetime(2026, 12, 9, 9, 0, 0, tzinfo=timezone.utc)
        features = compute_features_for_window(logs, window_start)

        assert features['failedLogins'] == 0
        assert features['successLogins'] == 2
        assert features['failedRatio'] == 0.0
        assert features['distinctHosts'] == 2
        assert features['distinctSrcIps'] == 1
        assert features['dbRowsTotal'] == 15
        assert features['web404Count'] == 0
        assert features['offHours'] == 0

    def test_reconnaissance_window(self):
        logs = [
            '203.0.113.45 - - [09/Dec/2026:01:12:00 +0000] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"',
            '203.0.113.45 - - [09/Dec/2026:01:12:01 +0000] "GET /.env HTTP/1.1" 404 811 "-" "Mozilla/5.0"',
            '203.0.113.45 - - [09/Dec/2026:01:15:45 +0000] "GET /api/health HTTP/1.1" 200 1234 "-" "Mozilla/5.0"',
        ]
        from datetime import datetime, timezone
        window_start = datetime(2026, 12, 9, 1, 0, 0, tzinfo=timezone.utc)
        features = compute_features_for_window(logs, window_start)

        assert features['failedLogins'] == 0
        assert features['successLogins'] == 0
        assert features['web404Count'] == 2
        assert features['offHours'] == 1

    def test_credential_access_window(self):
        logs = [
            '2026-12-09T01:35:12Z vpn-gw sshd[200]: Failed password for jdoe from 203.0.113.45 port 33333 ssh2',
            '2026-12-09T01:36:12Z vpn-gw sshd[201]: Failed password for jdoe from 203.0.113.45 port 33334 ssh2',
            '2026-12-09T01:37:12Z vpn-gw sshd[202]: Failed password for jdoe from 203.0.113.45 port 33335 ssh2',
        ]
        from datetime import datetime, timezone
        window_start = datetime(2026, 12, 9, 1, 0, 0, tzinfo=timezone.utc)
        features = compute_features_for_window(logs, window_start)

        assert features['failedLogins'] == 3
        assert features['successLogins'] == 0
        assert features['failedRatio'] == 1.0
        assert features['distinctSrcIps'] == 1
        assert features['offHours'] == 1

    def test_exfiltration_window(self):
        logs = [
            '2026-12-09 03:30:12 DB_USER=jdoe QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400',
            '2026-12-09 03:34:22 HOST=db-01 USER=jdoe PROCESS=rclone.exe ACTION=OUTBOUND_TRANSFER',
        ]
        from datetime import datetime, timezone
        window_start = datetime(2026, 12, 9, 3, 0, 0, tzinfo=timezone.utc)
        features = compute_features_for_window(logs, window_start)

        assert features['dbRowsTotal'] == 18400
        assert features['distinctHosts'] == 1
        assert features['offHours'] == 1

    def test_web_source_ips_are_counted(self):
        logs = [
            '203.0.113.45 - - [09/Dec/2026:09:12:00 +0000] "GET /one HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
            '198.51.100.8 - - [09/Dec/2026:09:13:00 +0000] "GET /two HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        ]
        features = compute_features_for_window(
            logs, datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc))
        assert features['distinctSrcIps'] == 2.0

    def test_web_windows_are_floored_in_utc(self, tmp_path):
        line = '203.0.113.45 - - [09/Dec/2026:03:12:05 +0200] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0"'
        record = {"line": line, "isAttack": False}
        path = tmp_path / "run.json"
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")

        rows = extract_features_from_run_json(str(path))

        assert rows[0]["windowStart"] == "2026-12-09T01:00:00Z"

    def test_cloud_windows_are_skipped_like_the_backend(self, tmp_path):
        line = "2026-12-09 02:21:44 CLOUD_USER=jdoe ACTION=AddUser RESOURCE=admins STATUS=SUCCESS"
        record = {"line": line, "isAttack": False}
        path = tmp_path / "run.json"
        path.write_text(json.dumps(record) + "\n", encoding="utf-8")

        assert extract_features_from_run_json(str(path)) == []


class TestModelScoring:
    """Tests for the trained model."""

    @classmethod
    def setup_class(cls):
        m = ThreatTraceModel()
        loaded = m.load("model")
        if not loaded:
            pytest.skip("Model not trained yet", allow_module_level=True)
        cls.model = m

    def test_model_loaded(self):
        assert self.model.is_loaded is True
        assert self.model.model is not None
        assert self.model.scaler is not None
        assert len(self.model.baselines) > 0
        assert len(self.model.global_baseline) > 0

    def test_score_uses_isolation_forest_and_keeps_baseline_explanations(self):
        # RECONNAISSANCE window
        features = {
            "failedLogins": 0.0,
            "successLogins": 0.0,
            "failedRatio": 0.0,
            "distinctHosts": 0.0,
            "distinctSrcIps": 1.0,
            "dbRowsTotal": 0.0,
            "web404Count": 389.0,
            "offHours": 1.0
        }
        result = self.model.score(features, "203.0.113.45")
        vector = np.array([[features[name] for name in self.model.feature_names]])
        raw_score = float(self.model.model.score_samples(self.model.scaler.transform(vector))[0])
        expected_score = float(self.model._normalize_isolation_forest_scores(np.array([raw_score]))[0])

        assert result['rawScore'] == pytest.approx(raw_score)
        assert result['score'] == pytest.approx(expected_score)
        assert 0.0 <= result['score'] <= 1.0
        assert result['scoringMethod'] == "ISOLATION_FOREST"
        assert result['topFeaturesSource'] == "ROBUST_BASELINE"
        assert result['baselineScore'] == result['zScore']
        assert 'web404Count' in [tf['name'] for tf in result['topFeatures']]

    def test_score_credential_access(self):
        features = {
            "failedLogins": 187.0,
            "successLogins": 0.0,
            "failedRatio": 1.0,
            "distinctHosts": 0.0,
            "distinctSrcIps": 1.0,
            "dbRowsTotal": 0.0,
            "web404Count": 0.0,
            "offHours": 1.0
        }
        result = self.model.score(features, "jdoe")
        assert 'failedLogins' in [tf['name'] for tf in result['topFeatures']]

    def test_score_exfiltration(self):
        features = {
            "failedLogins": 0.0,
            "successLogins": 0.0,
            "failedRatio": 0.0,
            "distinctHosts": 1.0,
            "distinctSrcIps": 0.0,
            "dbRowsTotal": 18400.0,
            "web404Count": 0.0,
            "offHours": 1.0
        }
        result = self.model.score(features, "jdoe")
        assert 'dbRowsTotal' in [tf['name'] for tf in result['topFeatures']]

    def test_score_normal_window_low(self):
        features = {
            "failedLogins": 0.0,
            "successLogins": 2.0,
            "failedRatio": 0.0,
            "distinctHosts": 2.0,
            "distinctSrcIps": 1.0,
            "dbRowsTotal": 15.0,
            "web404Count": 0.0,
            "offHours": 0.0
        }
        result = self.model.score(features, "alice")
        assert 0.0 <= result['score'] <= 1.0

    def test_threshold_relative_normalization_preserves_anomaly_direction(self):
        offset = float(self.model.model.offset_)
        values = self.model._normalize_isolation_forest_scores(
            np.array([0.0, offset, offset - (offset + 1.0) / 2.0, -1.0]))

        assert values.tolist() == pytest.approx([0.0, 0.0, 0.5, 1.0])
        assert all(0.0 <= value <= 1.0 for value in values)

    def test_batch_score(self):
        items = [
            {"entity": "jdoe", "windowStart": "2026-12-09T01:00:00Z", "features": {
                "failedLogins": 187.0, "successLogins": 0.0, "failedRatio": 1.0,
                "distinctHosts": 0.0, "distinctSrcIps": 1.0, "dbRowsTotal": 0.0,
                "web404Count": 0.0, "offHours": 1.0
            }},
            {"entity": "alice", "windowStart": "2026-12-09T09:00:00Z", "features": {
                "failedLogins": 0.0, "successLogins": 2.0, "failedRatio": 0.0,
                "distinctHosts": 2.0, "distinctSrcIps": 1.0, "dbRowsTotal": 15.0,
                "web404Count": 0.0, "offHours": 0.0
            }}
        ]
        results = self.model.batch_score(items)
        assert len(results) == 2
        assert results[0]['score'] == pytest.approx(self.model.score(items[0]["features"], "jdoe")["score"])
        assert results[1]['score'] == pytest.approx(self.model.score(items[1]["features"], "alice")["score"])

    def test_missing_model_artifacts_do_not_mark_model_loaded(self, tmp_path):
        missing_model = ThreatTraceModel()
        assert missing_model.load(str(tmp_path)) is False
        assert missing_model.is_loaded is False


class TestRunJsonStructure:
    """Tests for run.json ground truth format."""

    def test_run_json_exists(self):
        path = Path(__file__).parent.parent / "simulator" / "data" / "run.json"
        assert path.exists(), "run.json not found - run build_run.py first"

    def test_run_json_format(self):
        path = Path(__file__).parent.parent / "simulator" / "data" / "run.json"
        with open(path, "r") as f:
            for i, line in enumerate(f):
                record = json.loads(line)
                assert 'line' in record
                assert 'source' in record
                assert 'isAttack' in record
                assert 'stage' in record
                assert 'entity' in record
                assert 'windowStart' in record
                # Verify windowStart format
                assert record['windowStart'].endswith('Z')
                # Verify no source prefix in line
                assert not record['line'].startswith(('AUTH ', 'WEB ', 'DATABASE ', 'ENDPOINT ', 'CLOUD '))


if __name__ == "__main__":
    pytest.main([__file__, "-v"])