#!/usr/bin/env python3
"""
Attack Scenario Generator for ThreatTrace Simulator
Generates the 7-stage attack scenario for user jdoe with attacker IP 203.0.113.45
plus the msmith decoy user.
"""

import random
from datetime import datetime, timedelta

SEED = 42
random.seed(SEED)

ATTACKER_IP = "203.0.113.45"
ATTACK_USER = "jdoe"
DECOY_USER = "msmith"
DECOY_IP = "10.0.4.21"
VPN_GW = "vpn-gw"
HOSTS = ["app-02", "db-01", "fs-03"]

# Attack timestamps (UTC, 9 Dec 2026)
STAGE_TIMES = {
    "recon": (datetime(2026, 12, 9, 1, 12), datetime(2026, 12, 9, 1, 16)),
    "credential": (datetime(2026, 12, 9, 1, 35), datetime(2026, 12, 9, 1, 47)),
    "initial_access": datetime(2026, 12, 9, 2, 3),
    "privilege_escalation": datetime(2026, 12, 9, 2, 21),
    "lateral": (datetime(2026, 12, 9, 2, 40), datetime(2026, 12, 9, 2, 43)),
    "discovery": (datetime(2026, 12, 9, 2, 55), datetime(2026, 12, 9, 2, 58)),
    "exfiltration": datetime(2026, 12, 9, 3, 30),
    "exfiltration_transfer": datetime(2026, 12, 9, 3, 34),
}
DECOY_TIMES = (datetime(2026, 12, 9, 1, 15), datetime(2026, 12, 9, 1, 35))

RECON_PATHS = [
    "/admin", "/.env", "/wp-login.php", "/administrator", "/phpmyadmin",
    "/wp-admin", "/login", "/config", "/.git", "/backup", "/test", "/dev",
    "/staging", "/api", "/swagger", "/actuator", "/health", "/metrics"
]

def gen_recon_logs(start: datetime, end: datetime) -> list:
    """Stage 1: Reconnaissance - Web scanning from attacker IP."""
    logs = []
    current = start
    # 412 web lines, 389 return 404
    for i in range(412):
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        path = random.choice(RECON_PATHS)
        status = 404 if i < 389 else random.choice([200, 301, 302, 403])
        ua = "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
        ts_str = timestamp.strftime("%d/%b/%Y:%H:%M:%S %z")
        size = random.randint(200, 2000)
        logs.append(f'WEB {ATTACKER_IP} - - [{ts_str}] "GET {path} HTTP/1.1" {status} {size} "-" "{ua}"')
    logs.sort(key=lambda x: x.split("[")[1].split("]")[0])
    return logs

def gen_credential_logs(start: datetime, end: datetime) -> list:
    """Stage 2: Credential Access - Brute force on jdoe."""
    logs = []
    # 187 failed logins for jdoe from attacker IP
    for i in range(187):
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'AUTH {timestamp.isoformat()}Z {VPN_GW} sshd[{random.randint(100,999)}]: Failed password for {ATTACK_USER} from {ATTACKER_IP} port {random.randint(10000,65535)} ssh2')
    logs.sort(key=lambda x: x.split()[1])
    return logs

def gen_initial_access_log(timestamp: datetime) -> str:
    """Stage 3: Initial Access - Successful login after brute force."""
    return f'AUTH {timestamp.isoformat()}Z {VPN_GW} sshd[{random.randint(100,999)}]: Accepted password for {ATTACK_USER} from {ATTACKER_IP} port {random.randint(10000,65535)} ssh2'

def gen_privilege_escalation_log(timestamp: datetime) -> str:
    """Stage 4: Privilege Escalation - Add jdoe to Domain-Admins."""
    return f'CLOUD {timestamp.strftime("%Y-%m-%d %H:%M:%S")} CLOUD_USER={ATTACK_USER} ACTION=AddUserToGroup RESOURCE=Domain-Admins STATUS=SUCCESS'

def gen_lateral_movement_logs(start: datetime, end: datetime) -> list:
    """Stage 5: Lateral Movement - Access multiple internal servers."""
    logs = []
    for host in HOSTS:
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'ENDPOINT {timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST={host} USER={ATTACK_USER} PROCESS=ssh.exe ACTION=REMOTE_LOGIN')
    logs.sort(key=lambda x: x.split()[1])
    return logs

def gen_discovery_logs(start: datetime, end: datetime) -> list:
    """Stage 6: Discovery - Suspicious processes on db-01."""
    logs = []
    suspicious_processes = ["whoami.exe", "net.exe", "mimikatz.exe"]
    for proc in suspicious_processes:
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'ENDPOINT {timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST=db-01 USER={ATTACK_USER} PROCESS={proc} ACTION=PROCESS_START')
    logs.sort(key=lambda x: x.split()[1])
    return logs

def gen_exfiltration_log(timestamp: datetime) -> str:
    """Stage 7: Exfiltration - Large database read."""
    return f'DATABASE {timestamp.strftime("%Y-%m-%d %H:%M:%S")} DB_USER={ATTACK_USER} QUERY=SELECT * FROM customers STATUS=SUCCESS ROWS=18400'

def gen_exfiltration_transfer_log(timestamp: datetime) -> str:
    """Optional: Outbound transfer."""
    return f'ENDPOINT {timestamp.strftime("%Y-%m-%d %H:%M:%S")} HOST=db-01 USER={ATTACK_USER} PROCESS=rclone.exe ACTION=OUTBOUND_TRANSFER'

def gen_decoy_logs(start: datetime, end: datetime) -> list:
    """Decoy user msmith - exactly 5 failed logins, no success."""
    logs = []
    for i in range(5):
        timestamp = start + timedelta(seconds=random.randint(0, int((end - start).total_seconds())))
        logs.append(f'AUTH {timestamp.isoformat()}Z {VPN_GW} sshd[{random.randint(100,999)}]: Failed password for {DECOY_USER} from {DECOY_IP} port {random.randint(10000,65535)} ssh2')
    logs.sort(key=lambda x: x.split()[1])
    return logs

def generate_attack_logs() -> list:
    """Generate all attack scenario logs."""
    all_logs = []

    # Stage 1: Reconnaissance
    all_logs.extend(gen_recon_logs(*STAGE_TIMES["recon"]))

    # Stage 2: Credential Access
    all_logs.extend(gen_credential_logs(*STAGE_TIMES["credential"]))

    # Stage 3: Initial Access
    all_logs.append(gen_initial_access_log(STAGE_TIMES["initial_access"]))

    # Stage 4: Privilege Escalation
    all_logs.append(gen_privilege_escalation_log(STAGE_TIMES["privilege_escalation"]))

    # Stage 5: Lateral Movement
    all_logs.extend(gen_lateral_movement_logs(*STAGE_TIMES["lateral"]))

    # Stage 6: Discovery
    all_logs.extend(gen_discovery_logs(*STAGE_TIMES["discovery"]))

    # Stage 7: Exfiltration
    all_logs.append(gen_exfiltration_log(STAGE_TIMES["exfiltration"]))
    all_logs.append(gen_exfiltration_transfer_log(STAGE_TIMES["exfiltration_transfer"]))

    # Decoy
    all_logs.extend(gen_decoy_logs(*DECOY_TIMES))

    # Sort all by timestamp
    def extract_ts(log):
        parts = log.split()
        if parts[0] in ("AUTH", "WEB"):
            return parts[1]
        return parts[1]

    all_logs.sort(key=extract_ts)
    return all_logs

if __name__ == "__main__":
    logs = generate_attack_logs()

    with open("data/attack.txt", "w", encoding="utf-8") as f:
        for log in logs:
            f.write(log + "\n")

    # Statistics
    sources = {}
    stages = {}
    for log in logs:
        src = log.split()[0]
        sources[src] = sources.get(src, 0) + 1

    print(f"Generated {len(logs)} attack logs")
    for src, count in sorted(sources.items()):
        print(f"  {src}: {count}")

    # Count by stage
    stage_counts = {
        "Reconnaissance": 412,
        "Credential Access": 187,
        "Initial Access": 1,
        "Privilege Escalation": 1,
        "Lateral Movement": 3,
        "Discovery": 3,
        "Exfiltration": 2,
        "Decoy (msmith)": 5,
    }
    print("\nBy stage:")
    for stage, count in stage_counts.items():
        print(f"  {stage}: {count}")