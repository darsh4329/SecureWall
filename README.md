# SECUREWALL 🛡️🔌
[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Packet Capture](https://img.shields.io/badge/capture-Scapy%20%7C%20WinDivert-orange.svg)](https://scapy.net/)
[![TUI Framework](https://img.shields.io/badge/TUI-Textual-pink.svg)](https://textual.textualize.io/)

SECUREWALL is a modular, high-performance, cross-platform (Linux/Windows) personal firewall application written in Python. It captures IP traffic, maps active network flows to local running processes, inspects payloads for sensitive data signatures, blocks domains using custom DNS blacklists, profiles traffic with Isolation Forest anomalies, and displays them on a real-time TUI terminal dashboard.

---

## 📖 Table of Contents
1. [Core Features](#-core-features)
2. [Architecture Overview](#-architecture-overview)
3. [Installation & Setup](#-installation--setup)
4. [How to Run](#-how-to-run)
5. [Running Unit Tests](#-running-unit-tests)
6. [Visual Demo & Screenshots](#-visual-demo--screenshots)

---

## ⚡ Core Features

* **Real-time Flow capture & mapping**: Leverages raw socket/packet capture, mapping active connection sockets back to the executing system process and PID using `psutil`.
* **Deep Packet Inspection (DPI)**: Scans network payloads in transit via regular expression signature maps, detecting leaked sensitive data (e.g., credit card numbers, passwords, SSH keys) and firing alert triggers.
* **OS Dynamic Firewalls Enforcement**: Interfaces with platform native enforcers (e.g., `iptables`/`nftables` on Linux, and `netsh advfirewall` on Windows) to implement packet block rules on the fly.
* **DNS Sinkholing / Blacklist Filtering**: Inspects DNS queries and responses, blocking domains listed in local threat blacklists and redirecting bad requests.
* **Machine Learning Anomaly Profiler**: Utilizes `scikit-learn`'s Isolation Forest anomaly detection algorithm to construct a baseline profile of network behavior, flagging unusual traffic spikes or process socket rates.
* **GeoIP Location Resolution**: Enriches network flows with geographic country lookups using MaxMind's offline database with standard fallback resolution.
* **Rotating Audit JSON Logs**: Logs connection logs and DPI/anomaly alerts to structured rotating JSON Lines logs.
* **Daily PDF Audit Reports**: Generates professional daily network traffic, anomaly, and block report files using `ReportLab`.
* **Sleek TUI Terminal Dashboard**: Rendered using the `Textual` and `Rich` frameworks, providing tabs for live flows, rule creation, active blocks, and threat alert streams.

## 🖼️ Visual Demo & Screenshots

Here is a visual walk-through of the SECUREWALL application modules.
*(Place your screenshots in the `docs/screenshots/` directory to display them here)*

### 1. Live Traffic Monitor TUI
Shows real-time connection flows mapped back to processes, source/destination IPs, ports, protocols, and Country GeoIP location.
<img width="1920" height="1080" alt="Screenshot (324)" src="https://github.com/user-attachments/assets/60b9bc43-eccd-4775-a8d6-82ff293c5c35" />


---

## 🏛️ Architecture Overview

SECUREWALL's modular structure segregates packet acquisition, analysis pipelines, UI rendering, and firewall enforcement:

```text
securewall/
│
├── main.py                   # Central entry point orchestrating threads and handlers
├── requirements.txt           # Python package dependencies
├── README.md                  # Project documentation
│
├── config/
│   ├── rules.json            # Allow/Block rules filtering on IP, port, protocol, and process
│   └── settings.json         # General settings, DPI patterns, anomaly parameters, and DNS blocks
│
├── core/
│   ├── capture.py            # Platform capture engine (Scapy on Linux, WinDivert on Win)
│   ├── rules.py              # Evaluates packets against the rule engine JSON
│   └── enforcer.py           # OS dynamic block adapters (iptables on Linux, netsh on Windows)
│
├── analysis/
│   ├── dpi.py                # Regex scanner scanning payloads for credit cards/passwords
│   ├── dns_filter.py         # Inspects DNS packets and dynamically blocks threat IPs
│   └── anomaly.py            # Profiles process rates and flags anomalies with Isolation Forest
│
├── ui/
│   ├── dashboard.py          # Rich Textual dashboard displaying connection flows and metrics
│   └── notifications.py      # Desktop notifications wrapper for critical events
│
├── utils/
│   ├── logger.py             # Structured rotating JSON Lines packet & alert logger
│   ├── geoip.py              # MaxMind GeoIP Country resolver (with offline fallback logic)
│   └── reporting.py          # Daily PDF report creator using ReportLab
│
└── tests/
    └── test_rules.py         # Rule engine verification unit tests (pytest)
```

---

## ⚙️ Installation & Setup

### Prerequisites
* **Python 3.12+** installed on your system.
* **Administrator/Root Privileges**: Necessary for low-level packet capture (`pydivert` or raw socket sniffers).

### Step-by-Step Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/yourusername/securewall.git
   cd securewall
   ```

2. **Create a Virtual Environment** (Recommended):
   ```bash
   # On Windows
   python -m venv venv
   .\venv\Scripts\activate

   # On macOS/Linux
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install Dependencies**:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

4. **MaxMind GeoIP Database (Optional)**:
   For local offline country lookup, download the `GeoLite2-Country.mmdb` database file from MaxMind and place it inside the `config/` directory.

5. **WinDivert Driver Installation (Windows Only)**:
   * Packet capture on Windows requires the `pydivert` driver. 
   * Download the WinDivert binaries (`WinDivert.dll`, `WinDivert64.sys`) matching your system architecture and place them inside the root directory of this project.
   * *Fallback*: If WinDivert is unavailable, the capture engine automatically starts in a simulated demo mode so you can view/verify TUI Dashboard operation.

---

## 🚀 How to Run

> [!WARNING]
> Running SECUREWALL in live capture mode requires administrator/root privileges (`sudo` on Linux, `Administrator Prompt` on Windows).

### TUI Dashboard Mode
Run the firewall with the real-time Textual dashboard:
```bash
# On Linux
sudo python main.py

# On Windows (Run command prompt as Administrator)
python main.py
```

### Headless/Daemon Mode
To run without the dashboard as a background daemon (logging all actions into `logs/securewall.log`):
```bash
python main.py --no-ui
```

### Specifying Interfaces (Linux)
You can specify a target interface to sniff on:
```bash
sudo python main.py --interface eth0
```

---

## 🧪 Running Unit Tests

Run the rule matching engine unit tests to verify enforcer parsing:
```bash
pytest tests/
```

---
