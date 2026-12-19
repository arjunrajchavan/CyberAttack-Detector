# ThreatTrace backend (Spring Boot)

Detects multi-stage cyberattacks from raw logs: **parse -> rules -> ML anomaly score -> correlate into incidents -> response actions**.

Java 17, Spring Boot, H2 (file database in `./data`). Base URL `http://localhost:8080/api/v1`.

## Run

```
./mvnw spring-boot:run          # Windows: mvnw.cmd spring-boot:run
./mvnw test                     # unit tests + end-to-end test
docker compose up --build       # alternative
```

H2 console: `http://localhost:8080/h2-console` (JDBC URL `jdbc:h2:file:./data/threattrace`). Health: `/actuator/health`.
If the database schema changes between versions, delete the `data/` folder.

## Pipeline

1. `POST /ingest/raw/batch` receives a run: `{ "runId": "...", "rawLogs": ["...", ...] }`.
2. Parsers (auth, web, database, endpoint, cloud, simulator) turn lines into `SecurityEvent`s. Unparseable lines are counted as `skipped`.
3. `RuleEngine` raises alerts. 4. `AnomalyService` scores each user/IP per hour (Python ML service, or the built-in fallback).
5. `CorrelationService` groups alerts that share a user or IP within 6 h into one incident and computes the risk score.
6. `ActionRecommender` creates response actions for the incident.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/ingest/raw/batch` | Replay a run. Returns `{runId, stored, skipped, alerts, incidents}` |
| POST | `/ingest/raw` | One raw log line `{ "rawLog": "..." }` |
| POST | `/ingest` | One structured event |
| GET | `/runs` | All runs with counts |
| GET | `/events?runId=&q=&sourceType=&page=0&size=50` | Paged events, oldest first (size max 200) |
| GET | `/alerts?runId=&severity=` | Alerts, oldest first |
| GET | `/incidents?runId=` | Incident list, highest risk first |
| GET | `/incidents/{id}` | Detail: timeline, stages, score breakdown, actions |
| GET | `/incidents/{id}/graph` | Attack graph nodes and edges |
| PATCH | `/incidents/{id}` | `{ "status": "INVESTIGATING", "analystNotes": "..." }` (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE) |
| POST | `/incidents/{id}/actions/{actionId}/approve` | Approve a recommended action |
| GET | `/stats?runId=` | Dashboard numbers (latest run if no runId) |

Errors are `{ "status": 404, "message": "..." }`.

Example:
```
curl -X POST localhost:8080/api/v1/ingest/raw/batch -H "Content-Type: application/json" \
     -d '{"runId":"demo","rawLogs":["WEB 203.0.113.45 - - [09/Dec/2026:01:12:00 ] \"GET /x HTTP/1.1\" 404 10 \"-\" \"Nmap\""]}'
```

## Detection rules

| Rule | Fires when | Stage | MITRE |
|---|---|---|---|
| WEB_SCAN | 30+ HTTP 404s from one IP in 10 min | RECONNAISSANCE | T1595 |
| BRUTE_FORCE | 5+ failed logins for a user in 10 min | CREDENTIAL_ACCESS | T1110 |
| LOGIN_AFTER_BRUTE_FORCE | successful login within 1 h of a brute force | INITIAL_ACCESS | T1078 |
| ADMIN_GROUP_CHANGE | user added to an admin/root/owner group | PRIVILEGE_ESCALATION | T1098 |
| LATERAL_MOVEMENT | one user reaches 2+ hosts within 6 h | LATERAL_MOVEMENT | T1021 |
| SUSPICIOUS_PROCESS | mimikatz, procdump and similar tools | CREDENTIAL_ACCESS | T1003 |
| BULK_DB_READ | one query reads 10,000+ rows | COLLECTION | T1213 |
| DATA_EXFILTRATION | outbound transfer event | EXFILTRATION | T1048 |

## Risk score

`risk = severity x anomalyFactor x assetCriticality x stageMultiplier`, capped at 100.

- severity: CRITICAL 1.0, HIGH 0.75, MEDIUM 0.5, LOW 0.3 (highest alert in the incident)
- anomalyFactor = 0.5 + 0.5 x anomaly score (0.7 score used when the entity was not scored)
- assetCriticality: db/dc/fs hosts 1.0, app 0.8, other 0.6, no host 0.7
- stageMultiplier = 1.0 + 0.1 x number of distinct kill-chain stages

Buckets: Low < 40, Medium 40-64, High 65-84, Critical 85+. The full breakdown is returned in the incident detail.

## ML service

`application.properties`:
```
threattrace.ml.enabled=true
threattrace.ml.url=http://localhost:8000
threattrace.ml.timeout-ms=2000
```
The backend sends 8 features per entity per UTC hour to `POST {url}/score`. If the service is off, slow, or answers badly, the built-in fallback scorer (robust median/MAD z-score) is used and the incident shows `anomalySource = FALLBACK`; the pipeline never fails because of ML.
