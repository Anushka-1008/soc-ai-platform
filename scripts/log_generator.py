import time
import random

ATTACKS = [
    "Failed login from 192.168.1.5",
    "Failed login from 10.0.0.3",
    "Port scan detected from 203.0.113.9",
    "Malware detected on host-1",
    "Data exfiltration attempt to 8.8.8.8"
]

while True:
    log = random.choice(ATTACKS)

    with open("data/live_logs.txt", "a") as f:
        f.write(log + "\n")

    print(f"[LOG GENERATED] {log}")
    time.sleep(5)