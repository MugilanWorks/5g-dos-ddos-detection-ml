# Real-Time Performance-Aware DoS/DDoS Intrusion Detection and Mitigation in 5G Networks

> **Course:** `EC23801` — Project Work (Semester VIII, **8 Credits**)  
> **Institution:** Department of Electronics and Communication Engineering, College of Engineering Guindy (CEG), Anna University, Chennai – 600025  
> **Team Members:** Kalivaradan K (`2023105018`) • Mugilan R (`2023105050`) • Kishore R (`2023105522`)

---

## Overview

This repository hosts the architecture, implementation workspace, and hardware alert companion for an **8-credit 5G network-layer cybersecurity framework**.

Traditional network monitors relying only on throughput or latency thresholds struggle to separate **Denial-of-Service (DoS / DDoS)** flooding from benign heavy utilization ("flash crowds"). Meanwhile, offline intrusion datasets lack closed-loop Quality-of-Service (QoS) recovery testing inside an active 5G environment.

This project addresses both gaps by integrating a **software-simulated 5G Standalone (SA) network (`Open5GS + UERANSIM`)**, **1-second dual-plane telemetry** (QoS metrics + flow/protocol statistics + source IP entropy), **hybrid Machine Learning & Deep Learning (`Random Forest`, `XGBoost`, `1D CNN–LSTM`)**, **safeguarded automated mitigation (`iptables` / `tc`)**, and a live **`Streamlit` dashboard** (with an optional **ESP32** cyber-physical alert terminal).

> **Scope Boundary:** All live detection and prevention runs strictly on the **5G network / user plane (`ogstun` / N6)** rather than physical-layer RF hardware/SDR jamming, ensuring a realistic, verifiable 12-week live demonstration.

---

## System Architecture

```mermaid
flowchart TD
    subgraph L1["Layer 1: Simulated 5G SA Testbed (Open5GS + UERANSIM)"]
        UE_N["Normal UEs (iPerf3 / HTTP / Ping)"] --> GNB["5G gNodeB (UERANSIM nr-gnb)"]
        UE_A["Attacker UEs (Scapy / hping3 DoS & DDoS)"] --> GNB
        GNB -->|"N2 / N3 (GTP-U)"| CORE["Open5GS Core (AMF • SMF • UPF)"]
        CORE -->|"N6 / ogstun"| DN["Data Network (DN) Test Server"]
    end

    subgraph L2["Layer 2: 1-Second Dual Feature Extraction & Dataset Pipeline"]
        CORE -->|"Live Packet Tap (tcpdump / PyShark)"| WIN["1.0s Window Collector\nQoS (Throughput, RTT, Jitter, Loss, Retrans)\n+ Flow Stats & Source IP Entropy"]
        WIN -->|"T = 10 x N Buffer & Custom CSV"| DATA["Session-Split Dataset\n(Own 5G CSV + 5G-NIDD)"]
    end

    subgraph L3["Layer 3: Hybrid AI Detection, Mitigation & Observability"]
        DATA --> AI["Random Forest | XGBoost | 1D CNN-LSTM\n+ Validation-Tuned Ensemble\nOutput: Benign / DoS / DDoS"]
        AI --> MIT["Safeguarded Mitigation Controller\n(k-window gate + whitelist -> iptables / tc)"]
        MIT -->|"QoS Recovery Rule"| CORE
        AI --> UI["Streamlit Security Dashboard\n(Alerts, Metrics, QoS Recovery Graphs)"]
        MIT --> UI
        MIT -.->|"USB Serial / Wi-Fi HTTP"| ESP["Optional ESP32 Alert Terminal\n(SSD1306 OLED • RGB LEDs • Buzzer)"]
    end
```

---

## Focused 4-Paper Literature Synthesis

Rather than cluttering the study with off-scope SDR jamming papers, our design synthesizes **4 focused 2024–2025 research papers** and upgrades their ideas with modern 5G and ensemble techniques:

| # | Research Paper | Role | Core Idea Extracted | Modern Upgrade in This Project |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Samarakoon et al.** (*5G-NIDD*, arXiv / *IEEE Data Descriptions*, 2025) | **Main 5G Core Anchor Paper** | 5G attack taxonomy (Normal + 8 floods/DoS/scans) & warning against temporal leakage from random splits | Paired `5G-NIDD` + strict session-based splits with a live **`Open5GS + UERANSIM` SA testbed** generating custom labeled `ogstun` captures |
| **2** | **Estupiñán Cuesta et al.** (*MDPI Telecom*, 2025) | Testbed & Tree Baselines | Controlled reproducible DoS generation + **Random Forest** & **XGBoost** tabular benchmarks | Replaced wired Mininet SDN with 5G UPF streams (`iPerf3`/`Scapy`) + added **Source IP Entropy** to distinguish single-UE **DoS** from multi-UE **DDoS** |
| **3** | **Hernandez, Lai, & Ignatius** (*MDPI Electronics*, 2025) | Core DL Methodology (`1D CNN–LSTM`) | Multivariate sliding-window formulation + `ms` per-window inference delay budgeting | Designed time-windowed **`1D CNN–LSTM` (`T = 10 × N`)** combined via validation-tuned voting/stacking with **XGBoost & Random Forest** |
| **4** | **Sharma & Babbar** (*IEEE INCET*, 2024) | Core QoS & Mitigation Methodology | Directly using **throughput, latency, packet loss, and utilization** to trigger automated DDoS defense | Added ***k*-consecutive-window safeguards** + benign whitelist driving `iptables`/`tc` rules, live **Streamlit** plots, and optional **ESP32** hardware alerts |

---

## Repository Structure

```text
.
├── README.md                              # Project explanation, architecture & setup overview
├── .gitignore                             # Excludes venvs, raw PCAPs, datasets & trained weights
├── requirements.txt                       # Python dependencies (ML/DL, capture, UI & bridge)
│
├── configs/                               # Module 1: Open5GS & UERANSIM testbed configs
│   ├── README.md
│   ├── open5gs-gnb.yaml                   # [Implemented] gNodeB NGAP/GTP-U config (PLMN 999/70)
│   ├── ue_normal.yaml                     # [Implemented] Normal UE (IMSI 999700000000001)
│   ├── ue_attacker_1.yaml                 # [Implemented] Attacker UE 1 (IMSI 999700000000002)
│   └── ue_attacker_2.yaml                 # [Implemented] Attacker UE 2 (IMSI 999700000000003)
│
├── scripts/                               # Module 2: Traffic generation & capture automation
│   ├── README.md
│   ├── setup_ubuntu_24_04.sh              # [Implemented] Ubuntu 24.04 environment setup helper
│   ├── net_utils.py                       # [Implemented] 10.45.0.0/16 safety & namespace helpers
│   ├── dn_server.py                       # [Implemented] Data Network HTTP/Slowloris test server
│   ├── attack_gen.py                      # [Implemented] Controlled L3/L4/L7 flood generator
│   ├── run_session.py                     # [Implemented] Single isolated labeled session runner
│   └── collect_all_sessions.sh            # [Implemented] 12-session batch dataset collector
│
├── data/                                  # Modules 2 & 3: 5G-NIDD benchmark & custom CSVs
│   └── README.md
│
├── src/                                   # Modules 3–5: Feature extractor, trainers & mitigator
│   ├── README.md
│   └── esp32_bridge.py                    # [Implemented] Non-blocking ESP32 Serial/HTTP/MQTT bridge
│
├── models/                                # Module 4: Exported RF, XGBoost & 1D CNN-LSTM weights
│   └── README.md
│
├── dashboard/                             # Module 6: Live Streamlit QoS & alert dashboard
│   └── README.md
│
└── hardware/                              # Optional physical alert terminal companion
    ├── HARDWARE_WIRING_AND_SETUP.md       # BOM, ESP32 pinout, Arduino setup & run commands
    └── esp32_alert_terminal/
        └── esp32_alert_terminal.ino       # [Implemented] SSD1306 OLED + 3-LED + buzzer firmware
```

---

## Six Project Modules

| Module | Objective | Key Technologies |
| :--- | :--- | :--- |
| **Module 1 — 5G Simulation** | Deploy 5G SA core + simulated RAN/UEs routing traffic across `ogstun` to a DN server | `Open5GS` (`AMF, SMF, UPF`), `UERANSIM` (`nr-gnb`, `nr-ue`) |
| **Module 2 — Traffic & Own Dataset** | Generate isolated `Benign`, single-UE `DoS`, and multi-UE `DDoS` sessions | `iPerf3`, `Scapy`, `hping3`, `tcpdump`, `Wireshark` |
| **Module 3 — `1 s` Feature Pipeline** | Extract synchronized QoS metrics + flow/protocol stats + `T = 10 × N` sequences | `Python`, `Scapy`/`PyShark`, `Pandas`, `NumPy` |
| **Module 4 — Hybrid ML & DL** | Benchmark tabular baselines vs. temporal deep learning & tuned ensemble | `Random Forest`, `XGBoost`, `1D CNN–LSTM` (`TensorFlow/Keras`) |
| **Module 5 — Live Detection & Mitigation** | Detect threats live and apply safeguarded traffic rules on `ogstun` / N6 | `iptables`, `tc`, *k*-window & whitelist guardrails |
| **Module 6 — Dashboard & Alerting** | Visualize live UEs, attack class/confidence, and Before → During → After QoS recovery | `Streamlit`, `Plotly`, optional `ESP32` terminal |

---

## Getting Started

1. **Provision the Simulated 5G Testbed (`configs/` & Ubuntu):**  
   Configure Open5GS (`AMF`, `SMF`, `UPF`) and UERANSIM (`nr-gnb`, `nr-ue`) per [`configs/README.md`](configs/README.md), then verify `uesimtun*` → `ogstun` IP forwarding.
2. **Generate Controlled Traffic & Prepare Datasets (`scripts/` & `data/`):**  
   Follow [`scripts/README.md`](scripts/README.md) and [`data/README.md`](data/README.md) to benchmark **5G-NIDD** and record labeled `Benign`, `DoS`, and `DDoS` sessions with strict session-based train/test splits.
3. **Install Python Dependencies (inside Ubuntu `venv`):**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
4. **Test the Optional Hardware Alert Bridge Standalone:**  
   Wire an ESP32 DevKit V1 per [`hardware/HARDWARE_WIRING_AND_SETUP.md`](hardware/HARDWARE_WIRING_AND_SETUP.md), flash [`esp32_alert_terminal.ino`](hardware/esp32_alert_terminal/esp32_alert_terminal.ino), and cycle all 5 alert states (`NORMAL`, `DOS`, `DDOS`, `MITIGATED`, `RECOVERED`):
   ```bash
   python src/esp32_bridge.py --demo --esp32-serial /dev/ttyUSB0
   ```

---

## Project Status

- **Review 1 (Completed — 30%):**
  - Synthesized 5 core 2024–2025 research papers and finalized the 3-layer network-plane architecture.
  - Deployed **Ubuntu 24.04.5 LTS** (VirtualBox) with **MongoDB 8.0**, **Open5GS 5G Core** (`AMF`, `SMF`, `UPF`, `ogstun 10.45.0.1/16`), and **WebUI** (`:9999`).
  - Compiled **UERANSIM v3.4.0** (`nr-gnb`, `nr-ue`), provisioned 3 SIMs (`999700000000001–003`), and verified multi-UE network namespace isolation (`useNamespace: true`).
  - Verified live normal 5G baseline QoS: **0% Ping loss** (`13.837 ms` avg RTT), **100 Mbits/sec TCP receiver** throughput, and **4.99 Mbits/sec UDP** (`0.061 ms` jitter, `0/2600` loss).
  - Verified Python ML/DL environment (`~/5g-ids-venv`) and staged **`5G-NIDD`** benchmark locally (gitignored).
- **Review 2 (Next — 70%):** Collect 12 isolated labeled sessions (`scripts/collect_all_sessions.sh`), build 1-second dual-plane CSV feature extractor, and train/evaluate session-split `Random Forest`, `XGBoost`, and `1D CNN–LSTM` models.
- **Review 3 (Final — 100%):** Live `ogstun` detection, safeguarded `iptables`/`tc` mitigation with rollback, and `Streamlit` QoS recovery dashboard (+ optional ESP32 alert terminal).

---

## Dual-Axis Evaluation Criteria

- **Detection & Efficiency Axis:** Accuracy, Precision, Recall, Macro-F1, Per-Class Recall (`Benign` / `DoS` / `DDoS`), False-Positive Rate (`FPR`), Confusion Matrix, and per-window inference latency (`ms`).
- **5G Network QoS Axis:** Throughput (`Mbps`), RTT Latency (`ms`), Jitter (`ms`), Packet Loss (`%`), and recovery time (`s`) measured across **Baseline Normal → Unmitigated Attack → Mitigated Recovery**.

---

> **Academic Ethics Notice:** All traffic-flooding scripts (`Scapy`, `hping3`, `Slowloris`) developed for this project must be executed strictly inside isolated virtual/tunneled interfaces (`uesimtun*` → `ogstun`) in a controlled lab environment.
