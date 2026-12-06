"""
Synthetic traffic generator (canonical schema).

Creates labelled network traffic with benign flows plus four attack patterns
tuned to trip the rule engine's sliding-window thresholds:
  * port scan       (one source → many ports on one host)
  * DDoS flood      (one target hit by many sources at once)
  * SSH brute force (repeated auth attempts to port 22)
  * DNS tunnelling  (oversized UDP/53 payloads)

Outputs:
  data/sample.csv            labelled (normal + attacks)       — demo + evaluation
  data/sample_nolabel.csv    same rows without the label       — detection only
  data/malformed.csv         deliberate bad rows                — validation demo

Standard library only; run from the project root:  python data/generate_data.py
"""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
OUT = Path(__file__).resolve().parent
T0 = datetime(2026, 11, 1, 8, 0, 0)

INTERNAL = [f"192.168.1.{i}" for i in range(10, 60)]
SERVERS = ["93.184.216.34", "142.250.190.46", "151.101.65.140", "1.1.1.1", "8.8.8.8"]
# Benign browsing uses 80/443 only. 8080 is on the engine's sensitive-port
# watchlist, so using it for "normal" traffic would (correctly) trip the rule
# and flood the demo with false positives — keep normal traffic off it.
WEB_PORTS = [80, 443]

COLUMNS = ["timestamp", "source_ip", "destination_ip", "source_port",
           "destination_port", "protocol", "packet_length", "duration", "label"]

rows: list[dict] = []


def add(t, s, d, proto, sp, dp, plen, dur, label):
    rows.append({
        "timestamp": t.strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": s, "destination_ip": d, "source_port": sp,
        "destination_port": dp, "protocol": proto, "packet_length": plen,
        "duration": round(dur, 4), "label": label,
    })


# --- normal traffic -------------------------------------------------------- #
t = T0
for _ in range(1600):
    t += timedelta(seconds=random.randint(2, 40))
    kind = random.choices(["web", "dns"], weights=[0.8, 0.2])[0]
    if kind == "web":
        add(t, random.choice(INTERNAL), random.choice(SERVERS[:3]), "TCP",
            random.randint(49152, 65535), random.choice(WEB_PORTS),
            random.randint(64, 1400), random.uniform(0.01, 2.5), "Normal")
    else:
        add(t, random.choice(INTERNAL), random.choice(["1.1.1.1", "8.8.8.8"]), "UDP",
            random.randint(49152, 65535), 53, random.randint(60, 300),
            random.uniform(0.001, 0.08), "Normal")

# --- port scan: 203.0.113.88 sweeps 22 ports on 192.168.1.50 within ~1s ---- #
t = T0 + timedelta(hours=5)
for port in [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993,
             1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443, 9200]:
    t += timedelta(milliseconds=random.randint(10, 40))
    add(t, "203.0.113.88", "192.168.1.50", "TCP", random.randint(40000, 60000),
        port, random.choice([40, 44, 60]), random.uniform(0.001, 0.01), "PortScan")

# --- DDoS: 25 botnet IPs flood 192.168.1.80 in a 4s burst ------------------ #
t = T0 + timedelta(hours=9)
botnet = [f"198.51.100.{i}" for i in range(1, 26)]
for i in range(120):
    t += timedelta(milliseconds=random.randint(10, 40))
    add(t, random.choice(botnet), "192.168.1.80", "TCP", random.randint(1024, 65535),
        80, random.randint(40, 120), random.uniform(0.001, 0.05), "DDoS")

# --- SSH brute force: 45 attempts to port 22 ------------------------------- #
t = T0 + timedelta(hours=12)
for i in range(45):
    t += timedelta(seconds=1)
    add(t, "203.0.113.45", "192.168.1.10", "TCP", 30000 + i, 22,
        random.randint(200, 600), random.uniform(0.1, 0.5), "BruteForce")

# --- DNS tunnelling: oversized UDP/53 payloads ----------------------------- #
t = T0 + timedelta(hours=15)
for i in range(12):
    t += timedelta(seconds=random.randint(3, 10))
    add(t, "192.168.1.33", "8.8.8.8", "UDP", random.randint(49152, 65535), 53,
        random.randint(900, 1400), random.uniform(0.05, 0.3), "DNS_Tunneling")


def write(path: Path, records: list[dict], drop_label=False):
    cols = [c for c in COLUMNS if not (drop_label and c == "label")]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in records:
            w.writerow({c: r[c] for c in cols})


# shuffle so attacks are interleaved with normal traffic (engine re-sorts by time)
shuffled = rows[:]
random.shuffle(shuffled)
write(OUT / "sample.csv", shuffled)
write(OUT / "sample_nolabel.csv", shuffled, drop_label=True)

# malformed file for the validation demo
malformed = [dict(r) for r in shuffled[:40]]
malformed[3]["source_port"] = "not_a_port"
malformed[7]["source_ip"] = "999.999.999.999"
malformed[9]["destination_port"] = "70000"
malformed[15]["timestamp"] = "garbage"
write(OUT / "malformed.csv", malformed)

print(f"Wrote {len(rows)} rows -> sample.csv, sample_nolabel.csv, malformed.csv")
print("Attacks:", {k: sum(1 for r in rows if r['label'] == k)
                   for k in ('PortScan', 'DDoS', 'BruteForce', 'DNS_Tunneling')})
