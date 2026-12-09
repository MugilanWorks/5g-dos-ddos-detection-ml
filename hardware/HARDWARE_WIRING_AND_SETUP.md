# ESP32 Hardware Alert Terminal — Wiring, Setup & Demo Guide

This hardware module adds a physical **5G Security Alert & Telemetry Terminal** (~₹730–₹1,210) to the software-simulated 5G IDS (`Open5GS + UERANSIM` + `XGBoost / 1D CNN-LSTM`).

> **Technical Scope Note:** The ESP32 acts as a physical security alert and monitoring terminal driven by the Python IDS ([`src/live_detector_mitigator.py`](../src/live_detector_mitigator.py)) via [`src/esp32_bridge.py`](../src/esp32_bridge.py). The 5G RAN/Core remains simulated in `Open5GS + UERANSIM`.

---

## 1. Bill of Materials (~₹730–₹1,210)

| Component | Qty | Approx. Cost | Notes |
|---|---:|---:|---|
| ESP32 DevKit V1 (30-pin, CP2102/CH340) | 1 | ₹400–₹600 | Dual-mode USB Serial + Wi-Fi |
| 0.96" I2C OLED Display (SSD1306 128×64) | 1 | ₹150–₹250 | Default I2C address `0x3C` |
| 5mm LEDs (Green, Yellow, Red) | 3 | ₹15–₹30 | Status indicators |
| 220Ω–330Ω Resistors | 3 | ₹15–₹30 | One per LED |
| 3.3V Passive/Active Buzzer Module | 1 | ₹30–₹60 | Controlled via `tone()` |
| Breadboard + Jumper Wires | 1 set | ₹100–₹200 | Solderless prototyping |
| *(Optional)* Tactile Pushbutton | 1 | ₹10 | Mute buzzer on `GPIO 33` |

---

## 2. Pinout & Wiring Table

| Peripheral | ESP32 Pin | Notes |
|---|---|---|
| **OLED `VCC`** | `3V3` | **Use `3V3` (not `VIN`/`5V`)** for safe I2C levels |
| **OLED `GND`** | `GND` | Common ground |
| **OLED `SDA`** | `GPIO 21` | Hardware I2C SDA |
| **OLED `SCL`** | `GPIO 22` | Hardware I2C SCL |
| **Green LED (+)** | `GPIO 25` | Via `220Ω–330Ω` resistor → LED anode (`+`), cathode (`-`) to `GND` |
| **Yellow LED (+)** | `GPIO 26` | Via `220Ω–330Ω` resistor → LED anode (`+`), cathode (`-`) to `GND` |
| **Red LED (+)** | `GPIO 27` | Via `220Ω–330Ω` resistor → LED anode (`+`), cathode (`-`) to `GND` |
| **Buzzer (`+` / `SIG`)** | `GPIO 14` | Negative (`-`) to `GND` |
| *(Optional)* **Mute Button** | `GPIO 33` | Other leg to `GND` (`INPUT_PULLUP`) |

---

## 3. Alert State Mapping

| Network Condition | `hardware_state` | LEDs | Buzzer | OLED Banner |
|---|---|---|---|---|
| Normal traffic | `NORMAL` | Green ON | OFF | `NORMAL 5G` |
| DoS detected | `DOS` | Yellow ON | Short beep every `1.5s` | `DoS ALERT!` |
| DDoS detected | `DDOS` | Red ON | Rapid alarm every `0.55s` | `DDoS ALARM` |
| Mitigation active | `MITIGATED` | Green + Yellow ON | Confirmation chirp | `BLOCKED / MITIGATED` + blocked count |
| Traffic recovered | `RECOVERED` | Green ON | OFF | `RECOVERED` |

---

## 4. Flashing the Firmware (Arduino IDE)

1. Install **ESP32 board support** in Arduino IDE (*Boards Manager → `esp32` by Espressif Systems*).
2. Install these libraries (*Library Manager*):
   - `Adafruit SSD1306`
   - `Adafruit GFX Library`
   - `ArduinoJson`
3. Open [`esp32_alert_terminal/esp32_alert_terminal.ino`](esp32_alert_terminal/esp32_alert_terminal.ino).
4. *(Optional)* To use Wi-Fi HTTP alerts, set `WIFI_SSID` and `WIFI_PASS`. If left untouched, the ESP32 skips Wi-Fi in 8 seconds and works immediately over **USB Serial**.
5. Select **DOIT ESP32 DEVKIT V1** (or **ESP32 Dev Module**), pick the COM port, and upload.
6. Open Serial Monitor at `115200` baud to view its boot log (and assigned IP if Wi-Fi is configured).

---

## 5. Connecting to Python & VirtualBox Ubuntu

Choose **one** of these two ways depending on your demo setup:

### Option 1: USB Serial (Recommended for Classroom/Lab Demos — Works 100% Offline)
1. Install `pyserial` in your Python venv:
   ```bash
   pip install pyserial
   ```
2. In VirtualBox: **Settings → USB → Add USB Filter** for your ESP32 (`Silicon Labs CP210x` or `USB-SERIAL CH340`), so Ubuntu sees `/dev/ttyUSB0`.
3. Test all 5 states without running Open5GS:
   ```bash
   python src/esp32_bridge.py --demo --esp32-serial /dev/ttyUSB0
   ```
4. Run live 5G detection + ESP32 hardware alerts:
   ```bash
   sudo venv/bin/python src/live_detector_mitigator.py --iface ogstun --target 10.45.0.1 --enforce --esp32-serial /dev/ttyUSB0
   ```

### Option 2: Wi-Fi HTTP POST (No USB Passthrough Needed)
1. Set VirtualBox Network Adapter 1 (or add Adapter 2) to **Bridged Adapter** on the same Wi-Fi/hotspot as the ESP32.
2. Note the ESP32 IP printed on the OLED/Serial Monitor (e.g., `192.168.1.50`).
3. Test all 5 states:
   ```bash
   python src/esp32_bridge.py --demo --esp32-url http://192.168.1.50/alert
   ```
4. Run live 5G detection + ESP32 hardware alerts:
   ```bash
   sudo venv/bin/python src/live_detector_mitigator.py --iface ogstun --target 10.45.0.1 --enforce --esp32-url http://192.168.1.50/alert
   ```
