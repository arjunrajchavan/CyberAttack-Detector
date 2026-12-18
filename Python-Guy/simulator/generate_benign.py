#!/usr/bin/env python3
"""
Benign Log Generator for ThreatTrace Simulator
Generates 5,000-10,000 normal security events across all five log sources.
"""

import random
from datetime import datetime, timedelta

SEED = 42
random.seed(SEED)

USERS = [
    "alice", "bob", "carol", "dave", "eve", "frank", "grace", "henry",
    "svc-backup"  # service account
]
USER_IPS = {
    "alice": "10.0.1.10",
    "bob": "10.0.1.11",
    "carol": "10.0.1.12",
    "dave": "10.0.1.13",
    "eve": "10.0.1.14",
    "frank": "10.0.1.15",
    "grace": "10.0.1.16",
    "henry": "10.0.1.17",
    "svc-backup": "10.0.1.100",
}
HOSTS = ["vpn-gw", "web-01", "app-02", "db-01", "fs-03", "dc-01"]
WEB_PATHS = [
    "/", "/dashboard", "/api/users", "/api/reports", "/settings", "/profile",
    "/login", "/logout", "/help", "/docs", "/api/health", "/admin", "/.env"
]
WEB_METHODS = ["GET", "POST", "PUT", "DELETE"]
DB_QUERIES = [
    "SELECT * FROM customers WHERE id = ?",
    "SELECT * FROM orders WHERE user_id = ?",
    "SELECT COUNT(*) FROM products",
    "UPDATE users SET last_login = ? WHERE id = ?",
    "INSERT INTO audit_log (user, action) VALUES (?, ?)",
    "SELECT * FROM sessions WHERE user = ?",
    "SELECT name, email FROM users WHERE dept = ?",
    "DELETE FROM temp_files WHERE created < ?",
]
DB_TABLES = ["customers", "orders", "products", "users", "audit_log", "sessions"]
ENDPOINT_PROCESSES = [
    "chrome.exe", "firefox.exe", "code.exe", "python.exe", "node.exe",
    "java.exe", "powershell.exe", "cmd.exe", "explorer.exe", "teams.exe",
    "outlook.exe", "word.exe", "excel.exe", "svchost.exe", "lsass.exe"
]
CLOUD_ACTIONS = ["ConsoleLogin", "ListBuckets", "CreateAccessKey", "GetObject"]
CLOUD_RESOURCES = ["s3-bucket-prod", "s3-bucket-logs", "iam-user-backup", "ec2-instance-web"]

def random_time(base: datetime, hour_start=8, hour_end=16) -> datetime:
    """Generate a random time during business hours (UTC)."""
    hour = random.randint(hour_start, hour_end - 1)
    minute = random.randint(0, 59)
    second = random.randint(0, 59)
    return base.replace(hour=hour, minute=minute, second=second, microsecond=0)

def gen_auth_log(timestamp: datetime, user: str) -> str:
    """Generate AUTH log line (SSH login)."""
    ip = USER_IPS[user]
    host = "vpn-gw"
    # Mostly successful logins, occasional failures (0-2 per user per day)
    if random.random() < 0.05:  # 5% failure rate
        outcome = "Failed password"
        return f'AUTH {timestamp.isoformat()}Z {host} sshd[{random.randint(100,999)}]: {outcome} for {user} from {ip} port {random.randint(10000,65535)} ssh2'
    else:
        outcome = "Accepted password"
        return f'AUTH {timestamp.isoformat()}Z {host} sshd[{random.randint(100,999)}]: {outcome} for {user} from {ip} port {random.randint(10000,65535)} ssh2'

def gen_web_log(timestamp: datetime, user: str) -> str:
    """Generate WEB log line (nginx)."""
    ip = USER_IPS[user]
    method = random.choice(WEB_METHODS)
    resource = random.choice(WEB_PATHS)
    # Mostly 200/304, occasional 404 (<5 per IP total)
    status = random.choices([200, 304, 404, 500], weights=[85, 10, 4, 1])[0]
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    # nginx log format: IP - - [timestamp] "method resource HTTP/1.1" status size "-" "ua"
    ts_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S %z")
    size = random.randint(200, 5000)
    return f'WEB {ip} - - [{ts_str}] "{method} {resource} HTTP/1.1" {status} {size} "-" "{ua}"'

def gen_database_log(timestamp: datetime, user: str) -> str:
    """Generate DATABASE log line."""
    query = random.choice(DB_QUERIES)
    table = random.choice(DB_TABLES)
    # Rows always < 500 for benign
    rows = random.randint(1, 400)
    status = "SUCCESS" if random.random() > 0.02 else "ERROR"
    return f'DATABASE {timestamp.strftime("%Y-%m-%d %H:%M:%S")} DB_USER={user} QUERY={query} STATUS={status} ROWS={rows}'

def gen_endpoint_log(timestamp: datetime, user: str) -> str:
    """Generate ENDPOINT log line."""
    host = random.choice(HOSTS)
    process = random.choice(ENDPOINT_PROCESSES)
    action = "PROCESS_START"
    return f'ENDPOINT {timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST={host} USER={user} PROCESS={process} ACTION={action}'

def gen_cloud_log(timestamp: datetime, user: str) -> str:
    """Generate CLOUD log line."""
    action = random.choice(CLOUD_ACTIONS)
    resource = random.choice(CLOUD_RESOURCES)
    status = "SUCCESS" if random.random() > 0.05 else "FAILURE"
    return f'CLOUD {timestamp.strftime("%Y-%m-%d %H:%M:%S")} CLOUD_USER={user} ACTION={action} RESOURCE={resource} STATUS={status}'

def generate_benign_logs(num_events: int = 7500) -> list:
    """Generate benign logs distributed across all sources."""
    base_date = datetime(2026, 12, 9)
    logs = []

    # Distribute events across sources roughly equally
    sources = ["AUTH", "WEB", "DATABASE", "ENDPOINT", "CLOUD"]
    events_per_source = num_events // len(sources)
    remainder = num_events % len(sources)

    for source in sources:
        count = events_per_source + (1 if remainder > 0 else 0)
        remainder -= 1 if remainder > 0 else 0

        for _ in range(count):
            user = random.choice(USERS)
            timestamp = random_time(base_date)

            if source == "AUTH":
                logs.append(gen_auth_log(timestamp, user))
            elif source == "WEB":
                logs.append(gen_web_log(timestamp, user))
            elif source == "DATABASE":
                logs.append(gen_database_log(timestamp, user))
            elif source == "ENDPOINT":
                logs.append(gen_endpoint_log(timestamp, user))
            elif source == "CLOUD":
                logs.append(gen_cloud_log(timestamp, user))

    # Sort by timestamp
    logs.sort(key=lambda x: x.split()[1] if x.startswith(("AUTH", "WEB")) else x.split()[1])
    return logs

if __name__ == "__main__":
    logs = generate_benign_logs(7500)

    # Write to file
    with open("data/benign.txt", "w", encoding="utf-8") as f:
        for log in logs:
            f.write(log + "\n")

    # Print statistics
    sources = {}
    for log in logs:
        src = log.split()[0]
        sources[src] = sources.get(src, 0) + 1

    print(f"Generated {len(logs)} benign logs")
    for src, count in sorted(sources.items()):
        print(f"  {src}: {count}")