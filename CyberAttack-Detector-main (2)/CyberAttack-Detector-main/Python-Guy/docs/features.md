# ThreatTrace ML Service - Feature Definitions

This document defines the 8 behavioral features used by the ML service for anomaly detection.
These definitions must match the Java backend implementation exactly.

## Feature List

| # | Feature Name | Type | Description |
|---|--------------|------|-------------|
| 1 | `failedLogins` | integer | Number of failed login attempts (AUTH LOGIN_FAILED) in the window |
| 2 | `successLogins` | integer | Number of successful logins (AUTH LOGIN_SUCCESS) in the window |
| 3 | `failedRatio` | float | Ratio of failed logins to total logins (failedLogins / (failedLogins + successLogins)) |
| 4 | `distinctHosts` | integer | Number of distinct hosts accessed (from ENDPOINT logs) in the window |
| 5 | `distinctSrcIps` | integer | Number of distinct source IPs seen (from AUTH and WEB logs) in the window |
| 6 | `dbRowsTotal` | integer | Total database rows accessed (sum of ROWS from DATABASE logs) in the window |
| 7 | `web404Count` | integer | Number of HTTP 404 responses (from WEB logs) in the window |
| 8 | `offHours` | binary (0/1) | 1 if the window hour is outside 06:00-21:59 UTC, else 0 |

## Window Definition

- **Window size**: 1 hour (3600 seconds)
- **Window alignment**: UTC hour boundaries (e.g., 02:00:00Z - 02:59:59Z)
- **Entity**: Username (for AUTH, DATABASE, ENDPOINT, CLOUD) or Source IP (for WEB)

## Feature Computation Details

### 1. failedLogins
Count of AUTH log lines where outcome = "LOGIN_FAILED" (Failed password) for the entity in the window.

### 2. successLogins
Count of AUTH log lines where outcome = "LOGIN_SUCCESS" (Accepted password) for the entity in the window.

### 3. failedRatio
```
failedRatio = failedLogins / (failedLogins + successLogins)
```
If total logins = 0, failedRatio = 0.0.

### 4. distinctHosts
Count of unique HOST values from ENDPOINT logs where USER = entity in the window.

### 5. distinctSrcIps
Count of unique source IPs from:
- AUTH logs (the `from <IP>` field) where user = entity
- WEB logs (the client IP field) where the entity is the srcIp
in the window.

### 6. dbRowsTotal
Sum of ROWS values from DATABASE logs where DB_USER = entity in the window.

### 7. web404Count
Count of WEB log lines where statusCode = 404 and srcIp = entity in the window.

### 8. offHours
```
offHours = 1 if (window_hour < 6 or window_hour >= 22) else 0
```
Where `window_hour` is the UTC hour of the window start (0-23).

## Worked Examples

### Example 1: Normal Business-Hours User (alice, 09:00-09:59 UTC)

**Input Logs:**
```
2026-12-09T09:15:23Z vpn-gw sshd[123]: Accepted password for alice from 10.0.1.10 port 22222 ssh2
2026-12-09T09:20:45Z vpn-gw sshd[124]: Accepted password for alice from 10.0.1.10 port 22223 ssh2
10.0.1.10 - - [09/Dec/2026:09:25:10 +0000] "GET /dashboard HTTP/1.1" 200 1234 "-" "Mozilla/5.0..."
10.0.1.10 - - [09/Dec/2026:09:30:00 +0000] "GET /api/users HTTP/1.1" 200 5678 "-" "Mozilla/5.0..."
2026-12-09 09:35:12 DB_USER=alice QUERY=SELECT * FROM customers WHERE id = ? STATUS=SUCCESS ROWS=15
2026-12-09 09:40:22 HOST=web-01 USER=alice PROCESS=chrome.exe ACTION=PROCESS_START
2026-12-09 09:45:33 HOST=app-02 USER=alice PROCESS=code.exe ACTION=PROCESS_START
```

**Computed Features:**
```json
{
  "entity": "alice",
  "windowStart": "2026-12-09T09:00:00Z",
  "features": {
    "failedLogins": 0,
    "successLogins": 2,
    "failedRatio": 0.0,
    "distinctHosts": 2,
    "distinctSrcIps": 1,
    "dbRowsTotal": 15,
    "web404Count": 0,
    "offHours": 0
  }
}
```

### Example 2: Reconnaissance Attack (203.0.113.45, 01:00-01:59 UTC)

**Input Logs (412 web requests, 389 returning 404):**
```
203.0.113.45 - - [09/Dec/2026:01:12:00 +0000] "GET /admin HTTP/1.1" 404 1779 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
203.0.113.45 - - [09/Dec/2026:01:12:01 +0000] "GET /.env HTTP/1.1" 404 811 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
... (387 more 404s) ...
203.0.113.45 - - [09/Dec/2026:01:15:45 +0000] "GET /api/health HTTP/1.1" 200 1234 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
```

**Computed Features:**
```json
{
  "entity": "203.0.113.45",
  "windowStart": "2026-12-09T01:00:00Z",
  "features": {
    "failedLogins": 0,
    "successLogins": 0,
    "failedRatio": 0.0,
    "distinctHosts": 0,
    "distinctSrcIps": 1,
    "dbRowsTotal": 0,
    "web404Count": 389,
    "offHours": 1
  }
}
```

### Example 3: Credential Access + Initial Access (jdoe, 01:00-01:59 UTC)

**Input Logs:**
```
2026-12-09T01:35:12Z vpn-gw sshd[200]: Failed password for jdoe from 203.0.113.45 port 33333 ssh2
... (186 more failed passwords) ...
2026-12-09T02:03:45Z vpn-gw sshd[201]: Accepted password for jdoe from 203.0.113.45 port 44444 ssh2
```

**Computed Features (01:00 window - credential access):**
```json
{
  "entity": "jdoe",
  "windowStart": "2026-12-09T01:00:00Z",
  "features": {
    "failedLogins": 187,
    "successLogins": 0,
    "failedRatio": 1.0,
    "distinctHosts": 0,
    "distinctSrcIps": 1,
    "dbRowsTotal": 0,
    "web404Count": 0,
    "offHours": 1
  }
}
```

### Example 4: Exfiltration (jdoe, 03:00-03:59 UTC)

**Input Logs:**
```
2026-12-09 03:30:12 DB_USER=jdoe QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400
2026-12-09 03:34:22 HOST=db-01 USER=jdoe PROCESS=rclone.exe ACTION=OUTBOUND_TRANSFER
```

**Computed Features:**
```json
{
  "entity": "jdoe",
  "windowStart": "2026-12-09T03:00:00Z",
  "features": {
    "failedLogins": 0,
    "successLogins": 0,
    "failedRatio": 0.0,
    "distinctHosts": 1,
    "distinctSrcIps": 0,
    "dbRowsTotal": 18400,
    "web404Count": 0,
    "offHours": 1
  }
}
```

## Model Output

The Isolation Forest model returns:

```json
{
  "entity": "jdoe",
  "windowStart": "2026-12-09T02:00:00Z",
  "score": 0.97,
  "topFeatures": [
    {
      "name": "distinctHosts",
      "observed": 4,
      "baseline": 1.2
    },
    {
      "name": "dbRowsTotal",
      "observed": 18400,
      "baseline": 60
    }
  ]
}
```

- **score**: Anomaly score between 0 and 1 (higher = more anomalous). Threshold for alerting: 0.6
- **topFeatures**: Top 3 features with highest z-score deviation from entity's benign baseline

## Training Data

The model is trained on benign windows only (from `run.json` ground truth).
Benign data is generated by `generate_benign.py` with seed 42, producing ~7,500 normal events
across 5 log sources over ~8 hours (08:00-16:00 UTC) plus night-time service activity.

## API Contract

**POST /score**
```json
{
  "items": [
    {
      "entity": "jdoe",
      "windowStart": "2026-12-09T02:00:00Z",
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

**Response:**
```json
{
  "results": [
    {
      "entity": "jdoe",
      "windowStart": "2026-12-09T02:00:00Z",
      "score": 0.97,
      "topFeatures": [
        {"name": "distinctHosts", "observed": 4, "baseline": 1.2},
        {"name": "dbRowsTotal", "observed": 18400, "baseline": 60}
      ]
    }
  ]
}
```

**GET /health**
```json
{
  "status": "ok",
  "modelVersion": "1",
  "modelLoaded": true
}
```

If model is not loaded, `/score` returns HTTP 503 with:
```json
{ "message": "Model not loaded. Train the model first." }
```