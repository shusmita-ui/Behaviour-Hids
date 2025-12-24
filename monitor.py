import psutil
import time
import json
from datetime import datetime

# Load behavior rules
with open("rules.json", "r") as f:
    rules = json.load(f)

CPU_THRESHOLD = rules["cpu_threshold"]
SUSPICIOUS_PATHS = rules["suspicious_paths"]
TRUSTED_USERS = rules["trusted_users"]

ALERT_FILE = "alerts.log"

def log_alert(level, message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert = f"[{level}] {timestamp} - {message}\n"
    with open(ALERT_FILE, "a") as f:
        f.write(alert)
    print(alert.strip())

def monitor_processes():
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'exe']):
        try:
            name = proc.info['name']
            user = proc.info['username']
            cpu = proc.info['cpu_percent']
            path = proc.info['exe']

            # Rule 1: High CPU usage
            if cpu > CPU_THRESHOLD:
                log_alert(
                    "MEDIUM",
                    f"High CPU usage detected | Process: {name} | CPU: {cpu}% | User: {user}"
                )

            # Rule 2: Suspicious execution path
            if path:
                for sp in SUSPICIOUS_PATHS:
                    if path.startswith(sp):
                        log_alert(
                            "HIGH",
                            f"Suspicious process location | Process: {name} | Path: {path}"
                        )

            # Rule 3: Privilege escalation
            if user == "root" and name not in TRUSTED_USERS:
                log_alert(
                    "HIGH",
                    f"Possible privilege escalation | Process: {name} | User: root"
                )

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

if __name__ == "__main__":
    print("Behavior-Based HIDS started...")
    while True:
        monitor_processes()
        time.sleep(5)

