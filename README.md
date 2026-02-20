# 🛡️ Network IDS — Docker Compose

A lightweight **Network Intrusion Detection System** that:
- Captures live traffic from your **host NIC** using **Scapy**
- Runs **6 built-in detection rules** (port scan, DoS, ICMP flood, null scan, Xmas scan, SSH brute-force)
- Stores packet summaries and alerts in **MongoDB 7**
- Visualises everything in a **FastAPI + Chart.js dashboard** at `http://localhost:8080`

---

## 📁 Project Structure

```
network-ids/
├── docker-compose.yml          ← Orchestrates all 3 services
├── .env.example                ← Copy to .env and configure
├── mongo-init/
│   └── init.js                 ← Creates collections + indexes on first boot
├── ids/                        ← IDS Engine container
│   ├── Dockerfile
│   ├── requirements.txt
│   └── main.py                 ← Scapy capture + 6 detection rules
└── webapp/                     ← Web Dashboard container
    ├── Dockerfile
    ├── requirements.txt
    ├── main.py                 ← FastAPI REST API (9 endpoints)
    ├── static/
    │   └── styles.css
    └── templates/
        └── dashboard.html      ← 4-tab live dashboard with charts
```

---

## 🚀 Quick Start

### 1. Configure your environment

```bash
cp .env.example .env
```

Edit `.env`:
```env
MONGO_USER=admin
MONGO_PASS=changeme_please

# Find your NIC name:
#   ip link show
# Common names: eth0, ens33, enp3s0, wlan0
CAPTURE_IFACE=eth0

# Packets/sec from a single IP before a DoS alert fires
ALERT_THRESHOLD=100
```

### 2. Build and start

```bash
docker compose up --build -d
```

### 3. Open the dashboard

```
http://localhost:8080
```

### 4. Watch the IDS logs

```bash
docker compose logs -f ids_engine
```

### 5. Stop everything

```bash
docker compose down
```

To also delete stored data:
```bash
docker compose down -v
```

---

## 🔍 Detection Rules

| Rule             | Severity | Trigger                                                    |
|------------------|----------|------------------------------------------------------------|
| `PORT_SCAN`      | medium   | TCP SYN-only packet (no ACK)                               |
| `NULL_SCAN`      | medium   | TCP packet with zero flags (nmap recon technique)          |
| `XMAS_SCAN`      | medium   | TCP FIN+PSH+URG flags set (nmap Xmas scan)                 |
| `DOS_FLOOD`      | high     | ≥ `ALERT_THRESHOLD` packets/sec from one source IP         |
| `ICMP_FLOOD`     | medium   | > 50 ICMP packets/sec from one source IP                   |
| `SSH_BRUTEFORCE` | high     | > 20 TCP SYNs to port 22 from the same IP within 10 s     |

### Adding custom rules

Open `ids/main.py` and add a function with this signature:

```python
def rule_my_custom(pkt_doc: dict) -> dict | None:
    # pkt_doc keys: timestamp, src_ip, dst_ip, length,
    #               protocol, sport, dport, flags
    if ...:
        return {
            "rule":     "MY_RULE_NAME",
            "severity": "high",   # high | medium | low
            "message":  "Human-readable description",
        }
    return None
```

Then add it to the `RULES` list at the bottom of the file.

---

## 🌐 REST API Reference

All endpoints are available at `http://localhost:8080`.

| Method | Endpoint                  | Description                              | Key Params                           |
|--------|---------------------------|------------------------------------------|--------------------------------------|
| GET    | `/api/stats`              | Summary counters                         | —                                    |
| GET    | `/api/alerts`             | Alert log (recent first)                 | `limit`, `severity`, `rule`, `minutes` |
| GET    | `/api/packets`            | Packet log (recent first)                | `limit`, `protocol`, `src_ip`, `minutes` |
| GET    | `/api/top_sources`        | Top talker IPs by packet count           | `minutes`, `limit`                   |
| GET    | `/api/top_ports`          | Most targeted destination ports          | `minutes`, `limit`                   |
| GET    | `/api/protocol_breakdown` | TCP / UDP / ICMP / OTHER counts          | `minutes`                            |
| GET    | `/api/alert_rules`        | Alert count grouped by rule name         | `minutes`                            |
| GET    | `/api/alerts_timeline`    | Hourly alert counts for past N hours     | `hours`                              |
| GET    | `/api/packets_timeline`   | Per-minute packet counts for past N hours | `hours`                             |

Interactive API docs: `http://localhost:8080/docs`

---

## ⚙️ Environment Variables

| Variable          | Default  | Description                              |
|-------------------|----------|------------------------------------------|
| `MONGO_USER`      | `admin`  | MongoDB root username                    |
| `MONGO_PASS`      | `secret` | MongoDB root password                    |
| `CAPTURE_IFACE`   | `eth0`   | Host NIC to capture traffic from         |
| `ALERT_THRESHOLD` | `100`    | Packets/sec per source IP for DoS alert  |

---

## 🏗️ Architecture

```
┌────────────────────────────────┐
│   Host Network Interface       │   Real NIC (eth0, ens33, …)
└──────────────┬─────────────────┘
               │  network_mode: host
               │  CAP_NET_RAW + CAP_NET_ADMIN
┌──────────────▼─────────────────┐
│   ids_engine  (Python/Scapy)   │
│   ┌──────────────────────────┐ │
│   │ Packet capture loop      │ │
│   │ → process_packet()       │ │
│   │ → run 6 detection rules  │ │
│   │ → insert to MongoDB      │ │
│   └──────────────────────────┘ │
└──────────────┬─────────────────┘
               │  pymongo  (localhost:27017)
┌──────────────▼─────────────────┐
│   MongoDB 7                    │
│   db: ids                      │
│   collections:                 │
│     • packets  (+ 4 indexes)   │
│     • alerts   (+ 4 indexes)   │
└──────────────┬─────────────────┘
               │  pymongo  (mongodb:27017 via ids_net)
┌──────────────▼─────────────────┐
│   ids_webapp  (FastAPI)        │
│   ┌──────────────────────────┐ │
│   │ 9 REST API endpoints     │ │
│   │ Jinja2 HTML dashboard    │ │
│   │ Auto-refresh every 15 s  │ │
│   └──────────────────────────┘ │
│   → http://localhost:8080      │
└────────────────────────────────┘
```

**Note:** `ids_engine` uses `network_mode: host` so it shares the host's network
stack. This means it cannot join `ids_net` and instead connects to MongoDB on
`localhost:27017`. The `webapp` container uses the bridge network normally.

---

## 🔒 Security Notes

- Change `MONGO_PASS` in `.env` before deploying.
- MongoDB port `27017` is exposed locally for debugging — remove the `ports:` entry in `docker-compose.yml` for production.
- `CAP_NET_RAW` is required for raw packet capture. Only give this to the `ids_engine` container.
- The dashboard has no authentication — consider putting it behind a reverse proxy with basic auth for any non-local deployment.
