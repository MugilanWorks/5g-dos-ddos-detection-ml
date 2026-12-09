# `src/` — Detection, Feature Engineering, Mitigation & Hardware Bridge

## Currently Implemented
- [`esp32_bridge.py`](esp32_bridge.py) — Non-blocking alert bridge mapping detector outputs (`NORMAL`, `DOS`, `DDOS`, `MITIGATED`, `RECOVERED`) to an optional ESP32 hardware terminal over USB Serial (`--esp32-serial`), Wi-Fi HTTP POST (`--esp32-url`), or MQTT (`--esp32-mqtt`). Includes a standalone `--demo` test mode.

## Implementation Modules (To Build Using the Study Workbook)
- `extract_features.py` *(Module 3)* — Aggregates raw `ogstun` PCAPs / live captures + QoS probes into `1.0 s` aligned feature vectors and `(T = 10 × N)` sequence arrays per session.
- `train_models.py` *(Module 4)* — Trains & benchmarks **Random Forest**, **XGBoost**, **1D CNN–LSTM**, and a **Validation-Tuned Ensemble** using leak-free session splits (`StandardScaler` fit on train split only).
- `live_detector_mitigator.py` *(Module 5)* — Runs live `1 s` inference on `ogstun` and applies safeguarded `iptables` / `tc` rules after `k` consecutive high-confidence detections, respecting benign IP whitelists.
