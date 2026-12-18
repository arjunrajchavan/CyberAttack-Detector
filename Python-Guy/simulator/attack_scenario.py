#!/usr/bin/env python3
"""
Attack Scenario Generator for ThreatTrace Simulator
Generates the 7-stage attack scenario for user jdoe with attacker IP 203.0.113.45
plus the msmith decoy user.
"""

import random
from datetime import datetime, timedelta, timezone

SEED = 42
random.seed(SEED)

ATTACKER_IP = "203.0.113.45"
ATTACK_USER = "jdoe"
DECOY_USER = "msmith"
DECOY_IP = "10.0.4.21"
VPN_GW = "vpn-gw"
HOSTS = ["app-02", "db-01", "fs-03"]

# Attack timestamps (UTC, 9 Dec 2026) - using timezone-aware datetimes
STAGE_TIMES = {
    "recon": (datetime(2026, 12, 9, 1, 12, tzinfo=timezone.utc), datetime(2026, 12, 9, 1, 16, tzinfo=timezone.utc)),
    "credential": (datetime(2026, 12, 9, 1, 35, tzinfo=timezone.utc), datetime(2026, 12, 9, 1, 47, tzinfo=timezone.utc)),
    "initial_access": datetime(2026, 12, 9, 2, 3, tzinfo=timezone.utc),
    "privilege_escalation": datetime(2026, 12, 9, 2, 21, tzinfo=timezone.utc),
    "lateral": (datetime(2026, 12, 9, 2, 40, tzinfo=timezone.utc), datetime(2026, 12, 9, 2, 43, tzinfo=timezone.utc)),
    "discovery": (datetime(2026, 12, 9, 2, 55, tzinfo=timezone.utc), datetime(2026, 12, 9, 2, 58, tzinfo=timezone.utc)),
    "exfiltration": datetime(2026, 12, 9, 3, 30, tzinfo=timezone.utc),
    "exfiltration_transfer": datetime(2026, 12, 9, 3, 34, tzinfo=timezone.utc),
}
# Decoy: 5 failures at 2-minute intervals to fit in 10-min window for BRUTE_FORCE rule
DECOY_TIMES = [datetime(2026, 12, 9, 1, 15 + i*2, tzinfo=timezone.utc) for i in range(5)]

RECON_PATHS = [
    "/admin", "/.env", "/wp-login.php", "/administrator", "/phpmyadmin",
    "/wp-admin", "/login", "/config", "/.git", "/backup", "/test", "/dev",
    "/staging", "/api", "/swagger", "/actuator", "/health", "/metrics"
]


def gen_recon_logs(start: datetime, end: datetime) -> list:
    """Stage 1: Reconnaissance - Web scanning from attacker IP. Returns (logs, stage)."""
    logs = []
    # 412 web lines, 389 return 404
    for i in range(412):
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        path = random.choice(RECON_PATHS)
        status = 404 if i < 389 else random.choice([200, 301, 302, 403])
        ua = "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
        ts_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S %z")
        size = random.randint(200, 2000)
        logs.append(f'{ATTACKER_IP} - - [{ts_str}] "GET {path} HTTP/1.1" {status} {size} "-" "{ua}"')
    logs.sort(key=lambda x: x.split("[")[1].split("]")[0])
    return logs


def gen_credential_logs(start: datetime, end: datetime) -> list:
    """Stage 2: Credential Access - Brute force on jdoe. Returns (logs, stage)."""
    logs = []
    # 187 failed logins for jdoe from attacker IP
    for i in range(187):
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'{timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")} {VPN_GW} sshd[{random.randint(100,999)}]: Failed password for {ATTACK_USER} from {ATTACKER_IP} port {random.randint(10000,65535)} ssh2')
    logs.sort(key=lambda x: x.split()[0])
    return logs


def gen_initial_access_log(timestamp: datetime) -> str:
    """Stage 3: Initial Access - Successful login after brute force."""
    return f'{timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")} {VPN_GW} sshd[{random.randint(100,999)}]: Accepted password for {ATTACK_USER} from {ATTACKER_IP} port {random.randint(10000,65535)} ssh2'


def gen_privilege_escalation_log(timestamp: datetime) -> str:
    """Stage 4: Privilege Escalation - Add jdoe to Domain-Admins."""
    return f'{timestamp.strftime("%Y-%m-%d %H:%M:%S")} CLOUD_USER={ATTACK_USER} ACTION=AddUserToGroup RESOURCE=Domain-Admins STATUS=SUCCESS'


def gen_lateral_movement_logs(start: datetime, end: datetime) -> list:
    """Stage 5: Lateral Movement - Access multiple internal servers."""
    logs = []
    for host in HOSTS:
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'{timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST={host} USER={ATTACK_USER} PROCESS=ssh.exe ACTION=REMOTE_LOGIN')
    logs.sort(key=lambda x: x.split()[0])
    return logs


def gen_discovery_logs(start: datetime, end: datetime) -> list:
    """Stage 6: Discovery - Suspicious processes on db-01.
    whoami.exe and net.exe are DISCOVERY; mimikatz.exe is CREDENTIAL_ACCESS per backend rule."""
    logs = []
    suspicious_processes = ["whoami.exe", "net.exe", "mimikatz.exe"]
    for proc in suspicious_processes:
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'{timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST=db-01 USER={ATTACK_USER} PROCESS={proc} ACTION=PROCESS_START')
    logs.sort(key=lambda x: x.split()[0])
    return logs


def gen_exfiltration_log(timestamp: datetime) -> str:
    """Stage 7: Exfiltration - Large database read (COLLECTION per backend)."""
    return f'{timestamp.strftime("%Y-%m-%d %H:%M:%S")} DB_USER={ATTACK_USER} QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400'


def gen_exfiltration_transfer_log(timestamp: datetime) -> str:
    """Optional: Outbound transfer (EXFILTRATION per backend)."""
    return f'{timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST=db-01 USER={ATTACK_USER} PROCESS=rclone.exe ACTION=OUTBOUND_TRANSFER'


def gen_decoy_logs(timestamps: list) -> list:
    """Decoy user msmith - exactly 5 failed logins at 2-min intervals, no success."""
    logs = []
    for ts in timestamps:
        logs.append(f'{ts.strftime("%Y-%m-%dT%H:%M:%SZ")} {VPN_GW} sshd[{random.randint(100,999)}]: Failed password for {DECOY_USER} from {DECOY_IP} port {random.randint(10000,65535)} ssh2')
    logs.sort(key=lambda x: x.split()[0])
    return logs


def generate_attack_logs() -> list:
    """Generate all attack scenario logs with stage labels."""
    all_logs = []  # list of (log_line, stage, entity)

    # Stage 1: Reconnaissance - web logs use attacker IP as entity
    for log in gen_recon_logs(*STAGE_TIMES["recon"]):
        all_logs.append((log, "RECONNAISSANCE", ATTACKER_IP))

    # Stage 2: Credential Access - auth logs use user as entity
    for log in gen_credential_logs(*STAGE_TIMES["credential"]):
        all_logs.append((log, "CREDENTIAL_ACCESS", ATTACK_USER))

    # Stage 3: Initial Access
    all_logs.append((gen_initial_access_log(STAGE_TIMES["initial_access"]), "INITIAL_ACCESS", ATTACK_USER))

    # Stage 4: Privilege Escalation
    all_logs.append((gen_privilege_escalation_log(STAGE_TIMES["privilege_escalation"]), "PRIVILEGE_ESCALATION", ATTACK_USER))

    # Stage 5: Lateral Movement
    for log in gen_lateral_movement_logs(*STAGE_TIMES["lateral"]):
        all_logs.append((log, "LATERAL_MOVEMENT", ATTACK_USER))

    # Stage 6: Discovery
    for log in gen_discovery_logs(*STAGE_TIMES["discovery"]):
        # mimikatz.exe -> CREDENTIAL_ACCESS, others -> DISCOVERY
        if "mimikatz.exe" in log:
            all_logs.append((log, "CREDENTIAL_ACCESS", ATTACK_USER))
        else:
            all_logs.append((log, "DISCOVERY", ATTACK_USER))

    # Stage 7: Exfiltration (COLLECTION + EXFILTRATION)
    all_logs.append((gen_exfiltration_log(STAGE_TIMES["exfiltration"]), "COLLECTION", ATTACK_USER))
    all_logs.append((gen_exfiltration_transfer_log(STAGE_TIMES["exfiltration_transfer"]), "EXFILTRATION", ATTACK_USER))

    # Decoy
    for log in gen_decoy_logs(DECOY_TIMES):
        all_logs.append((log, "DECOY", DECOY_USER))

    # Sort all by timestamp
    def extract_ts(log_tuple):
        log = log_tuple[0]
        # Auth: 2026-12-09T01:41:07Z ...
        # Web: 203.0.113.45 - - [09/Dec/2026:01:12:05 +0000] ...
        # Others: 2026-12-09 02:21:44 ...
        parts = log.split()
        if parts[0].startswith("2026-") and "T" in parts[0]:
            return parts[0]
        elif parts[0].startswith("2026-"):
            return f"{parts[0]}T{parts[1]}"
        elif parts[0].count(".") == 3:  # IP address
            for part in parts:
                if part.startswith("["):
                    return part[1:part.find("]")].split()[0]
        return "0000"

    all_logs.sort(key=extract_ts)
    return all_logs


if __name__ == "__main__":
    logs = generate_attack_logs()

    with open("data/attack.txt", "w", encoding="utf-8") as f:
        for log, stage, entity in logs:
            f.write(log + "\n")

    # Statistics
    sources = {}
    stages = {}
    for log, stage, entity in logs:
        # Detect source from format
        if log.startswith("2026-12-09T") and "sshd" in log:
            src = "AUTH"
        elif log[0].isdigit() and " - - [" in log:
            src = "WEB"
        elif log.startswith("2026-12-09 ") and "DB_USER=" in log:
            src = "DATABASE"
        elif log.startswith("2026-12-09 ") and "HOST=" in log:
            src = "ENDPOINT"
        elif log.startswith("2026-12-09 ") and "CLOUD_USER=" in log:
            src = "CLOUD"
        else:
            src = "UNKNOWN"
        sources[src] = sources.get(src, 0) + 1
        stages[stage] = stages.get(stage, 0) + 1

    print(f"Generated {len(logs)} attack logs")
    for src, count in sorted(sources.items()):
        print(f"  {src}: {count}")

    print("\nBy stage:")
    for stage, count in sorted(stages.items()):
        print(f"  {stage}: {count}")