# Real-Time Performance-Aware DoS/DDoS Intrusion Detection and Mitigation in 5G Networks

A software-based 5G network-layer security framework that combines a simulated **5G Standalone (SA)** testbed (`Open5GS` + `UERANSIM`), **1-second dual-plane telemetry** (QoS metrics + flow/protocol statistics + source IP entropy), **hybrid Machine Learning & Deep Learning** (`Random Forest`, `XGBoost`, `1D CNN–LSTM`), **safeguarded automated mitigation** (`iptables` / `tc`), and a live **`Streamlit` dashboard** with an optional **ESP32** alert terminal.

---

## Overview

Traditional network monitors relying only on static throughput or latency thresholds struggle to separate **Denial-of-Service (DoS / DDoS)** flooding from legitimate heavy traffic ("flash crowds"). Meanwhile, offline intrusion datasets do not validate closed-loop Quality-of-Service (QoS) recovery inside an active 5G Core user plane.

This project addresses both challenges by:

- Running a full software **5G Standalone (SA)** environment (`Open5GS` Core + `UERANSIM` RAN/UE) with isolated Linux network namespaces per UE (`useNamespace: true`).
- Extracting synchronized **1-second dual-plane features**: QoS performance indicators (`throughput`, `RTT`, `jitter`, `packet loss`, `retransmissions`) alongside flow/protocol metrics and **Source IP Entropy** (to distinguish single-UE **DoS** from multi-UE **DDoS**).
- Comparing tabular baselines (**Random Forest**, **XGBoost**) against a temporal **1D CNN–LSTM (`T = 10 × N`)** model and a validation-tuned ensemble using **strict session-based train/test splits** (preventing temporal leakage).
- Applying **safeguarded `iptables` / `tc` mitigation** (*k*-consecutive-window confirmation, confidence threshold, benign whitelist, and rollback) to restore user-plane QoS while monitoring live on **`Streamlit`**.

> **Scope:** All live packet capture, detection, and mitigation operate on the **5G network / user plane (`ogstun` / N6)** rather than physical-layer RF/SDR jamming.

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
        WIN -->|"T = 10 x N Buffer & Custom CSV"| DATA["Session-Split Dataset\n(Custom 5G CSV + 5G-NIDD)"]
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

## Repository Structure

```text
.
├── README.md                              # Project overview, architecture & setup guide
├── .gitignore                             # Excludes venvs, raw PCAPs, datasets & model weights
├── requirements.txt                       # Python dependencies (ML/DL, capture, UI & bridge)
│
├── configs/                               # Module 1: Open5GS & UERANSIM testbed configs
│   ├── README.md
│   ├── open5gs-gnb.yaml                   # gNodeB NGAP/GTP-U config (PLMN 999/70, TAC 1, SST 1)
│   ├── ue_normal.yaml                     # Normal UE (IMSI 999700000000001)
│   ├── ue_attacker_1.yaml                 # Attacker UE 1 (IMSI 999700000000002)
│   └── ue_attacker_2.yaml                 # Attacker UE 2 (IMSI 999700000000003)
│
├── scripts/                               # Module 2: Traffic generation & capture automation
│   ├── README.md
│   ├── setup_ubuntu_24_04.sh              # Ubuntu 24.04 environment setup helper
│   ├── net_utils.py                       # 10.45.0.0/16 safety guardrails & namespace discovery
│   ├── dn_server.py                       # Data Network HTTP/Slowloris test server (:8080)
│   ├── attack_gen.py                      # Controlled L3/L4/L7 flood generator
│   ├── run_session.py                     # Single isolated labeled session runner
│   └── collect_all_sessions.sh            # 12-session batch dataset collector
│
├── data/                                  # Modules 2 & 3: Local datasets (gitignored)
│   └── README.md
│
├── src/                                   # Modules 3–5: Feature extractor, trainers & mitigator
│   ├── README.md
│   └── esp32_bridge.py                    # Non-blocking ESP32 Serial/HTTP/MQTT alert bridge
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
        └── esp32_alert_terminal.ino       # SSD1306 OLED + 3-LED + buzzer firmware
```

---

## System Modules

| Module | Objective | Key Technologies |
| :--- | :--- | :--- |
| **Module 1 — 5G Simulation** | Deploy 5G SA core + simulated RAN/UEs routing traffic across `ogstun` to a DN server | `Open5GS` (`AMF, SMF, UPF`), `UERANSIM` (`nr-gnb`, `nr-ue`) |
| **Module 2 — Traffic & Dataset Collection** | Generate isolated `Benign`, single-UE `DoS`, and multi-UE `DDoS` sessions | `iPerf3`, `Scapy`, `hping3`, `tcpdump`, `Wireshark` |
| **Module 3 — `1 s` Feature Pipeline** | Extract synchronized QoS metrics + flow/protocol stats + `T = 10 × N` sequences | `Python`, `Scapy`/`PyShark`, `Pandas`, `NumPy` |
| **Module 4 — Hybrid ML & DL** | Benchmark tabular baselines vs. temporal deep learning & tuned ensemble | `Random Forest`, `XGBoost`, `1D CNN–LSTM` (`TensorFlow/Keras`) |
| **Module 5 — Live Detection & Mitigation** | Detect threats live and apply safeguarded traffic rules on `ogstun` / N6 | `iptables`, `tc`, *k*-window & whitelist guardrails |
| **Module 6 — Dashboard & Alerting** | Visualize live UEs, attack class/confidence, and Before → During → After QoS recovery | `Streamlit`, `Plotly`, optional `ESP32` terminal |

---

## Research Basis

| # | Reference | Core Concept Used | Implementation Upgrade |
| :-: | :--- | :--- | :--- |
| **1** | **Samarakoon et al.** (*5G-NIDD*, *IEEE Data Descriptions*, 2025) | 5G attack taxonomy (Normal + floods/DoS/scans) & temporal leakage warning | Paired `5G-NIDD` with strict session-based splits and live `Open5GS + UERANSIM` `ogstun` captures |
| **2** | **Estupiñán Cuesta et al.** (*MDPI Telecom*, 2025) | Controlled DoS generation + `Random Forest` & `XGBoost` tabular baselines | Extended to 5G UPF tunnels + added **Source IP Entropy** to distinguish `DoS` vs. `DDoS` |
| **3** | **Hernandez, Lai, & Ignatius** (*MDPI Electronics*, 2025) | Multivariate sliding-window `1D CNN–LSTM` & per-window inference budgeting | `T = 10 × N` 1-second sequences fused via validation-tuned ensemble with `RF` & `XGBoost` |
| **4** | **Sharma & Babbar** (*IEEE INCET*, 2024) | Using throughput, latency, packet loss & utilization for automated DDoS defense | Added *k*-consecutive-window confirmation, benign whitelist, auto-rollback & `Streamlit`/`ESP32` alerts |
| **5** | **Nayak & Bhattacharyya** (*MDPI Future Internet*, 2024) | Dual-axis IDS evaluation (accuracy + QoS recovery) | Live `Baseline → Attack → Mitigated Recovery` evaluation inside Open5GS |

---

## Getting Started

1. **Provision the 5G Testbed (`configs/` & Ubuntu 24.04):**  
   Run [`scripts/setup_ubuntu_24_04.sh`](scripts/setup_ubuntu_24_04.sh) inside an Ubuntu 24.04 VM, configure `Open5GS` (`AMF`, `SMF`, `UPF`, `MongoDB`) and `UERANSIM` (`nr-gnb`, `nr-ue`) per [`configs/README.md`](configs/README.md), and verify `uesimtun*` → `ogstun` connectivity.
2. **Generate Controlled Traffic & Datasets (`scripts/` & `data/`):**  
   Follow [`scripts/README.md`](scripts/README.md) and [`data/README.md`](data/README.md) to stage `5G-NIDD` and collect 12 labeled isolated sessions (`benign`, `dos`, `ddos`) using `scripts/collect_all_sessions.sh`.
3. **Install Python Dependencies:**
   ```bash
   python3 -m venv ~/5g-ids-venv
   source ~/5g-ids-venv/bin/activate
   pip install -r requirements.txt
   ```
4. **Test the Optional ESP32 Alert Terminal (Standalone):**  
   Wire an ESP32 DevKit V1 per [`hardware/HARDWARE_WIRING_AND_SETUP.md`](hardware/HARDWARE_WIRING_AND_SETUP.md), flash [`esp32_alert_terminal.ino`](hardware/esp32_alert_terminal/esp32_alert_terminal.ino), and cycle alert states:
   ```bash
   python src/esp32_bridge.py --demo --esp32-serial /dev/ttyUSB0
   ```

---

## Evaluation Metrics

- **Detection & Efficiency:** Accuracy, Precision, Recall, Macro-F1, Per-Class Recall (`Benign` / `DoS` / `DDoS`), False-Positive Rate (`FPR`), Confusion Matrix, and per-window inference latency (`ms`).
- **5G Network QoS:** Throughput (`Mbps`), RTT Latency (`ms`), Jitter (`ms`), Packet Loss (`%`), and recovery time (`s`) across **Normal Baseline → Unmitigated Attack → Mitigated Recovery**.

---

> **Safety Notice:** All traffic-flooding scripts (`Scapy`, `hping3`, `Slowloris`) are strictly confined to the isolated virtual lab subnet (`10.45.0.0/16` inside `ueransim-*` namespaces → `ogstun`).
