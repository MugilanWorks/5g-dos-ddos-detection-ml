"""Non-blocking alert bridge from the 5G IDS engine to an ESP32 hardware terminal.

Supports three transport modes without blocking the 1-second detection loop:
1. HTTP POST (`--esp32-url http://<esp32-ip>/alert`) using Python stdlib.
2. USB Serial (`--esp32-serial /dev/ttyUSB0` or `COM3`) using `pyserial`.
3. MQTT publish (`--esp32-mqtt <host[:port]>`) using `paho-mqtt`.
"""

from __future__ import annotations

import argparse
import json
import queue
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional


VALID_HW_STATES = ("NORMAL", "DOS", "DDOS", "MITIGATED", "RECOVERED")


def derive_hardware_state(
    pred_label: str,
    mitigation_action: str,
    mitigation_active: bool,
    recovered_just_now: bool = False,
) -> str:
    """Map detector + mitigator outputs to one of the 5 ESP32 display states."""
    if recovered_just_now:
        return "RECOVERED"
    if mitigation_action != "None" or (mitigation_active and pred_label == "Benign"):
        return "MITIGATED"
    if pred_label == "DDoS":
        return "DDOS"
    if pred_label == "DoS":
        return "DOS"
    return "NORMAL"


def build_esp32_payload(record: dict[str, Any]) -> dict[str, Any]:
    """Build a compact JSON payload suitable for ESP32 OLED/LED/buzzer rendering."""
    state = str(record.get("hardware_state") or "NORMAL").upper()
    if state not in VALID_HW_STATES:
        state = "NORMAL"

    blocked_ips = record.get("blocked_ips") or []
    return {
        "state": state,
        "label": str(record.get("pred_label", "Benign")),
        "confidence": round(float(record.get("confidence", 0.0)), 3),
        "throughput_mbps": round(float(record.get("throughput_mbps", 0.0)), 2),
        "rtt_ms": round(float(record.get("rtt_ms", 0.0)), 1),
        "loss_pct": round(float(record.get("packet_loss_pct", 0.0)), 1),
        "ues": int(record.get("connected_ues", 0)),
        "src_ip": str(record.get("top_src_ip") or "-"),
        "blocked_count": len(blocked_ips),
        "mitigated": bool(record.get("mitigation_active", False)),
    }


@dataclass
class ESP32BridgeConfig:
    http_url: Optional[str] = None
    serial_port: Optional[str] = None
    baudrate: int = 115200
    mqtt_broker: Optional[str] = None
    mqtt_topic: str = "5gids/alerts"
    timeout_s: float = 0.6


class ESP32Bridge:
    """Asynchronous latest-wins sender so hardware I/O never stalls 5G inference."""

    def __init__(self, config: ESP32BridgeConfig):
        self.config = config
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._serial_conn = None
        self._mqtt_client = None
        self._last_error_ts = 0.0

        if self.enabled:
            self._init_transports()
            self._thread = threading.Thread(target=self._worker, name="esp32-bridge", daemon=True)
            self._thread.start()

    @property
    def enabled(self) -> bool:
        return bool(self.config.http_url or self.config.serial_port or self.config.mqtt_broker)

    def _warn_throttled(self, msg: str) -> None:
        now = time.monotonic()
        if now - self._last_error_ts >= 5.0:
            self._last_error_ts = now
            print(f"[ESP32Bridge] {msg}")

    def _init_transports(self) -> None:
        if self.config.serial_port:
            try:
                import serial  # type: ignore

                self._serial_conn = serial.Serial(
                    self.config.serial_port,
                    baudrate=self.config.baudrate,
                    timeout=self.config.timeout_s,
                    write_timeout=self.config.timeout_s,
                )
                # Give ESP32 USB-UART chips a moment after DTR reset on open
                time.sleep(1.5)
                print(f"[ESP32Bridge] Serial connected on {self.config.serial_port} @ {self.config.baudrate}")
            except ImportError:
                self._warn_throttled("pyserial is not installed; run `pip install pyserial` for USB Serial mode.")
            except Exception as exc:
                self._warn_throttled(f"Serial open failed ({self.config.serial_port}): {exc}")

        if self.config.mqtt_broker:
            try:
                import paho.mqtt.client as mqtt  # type: ignore

                host, _, port_str = self.config.mqtt_broker.partition(":")
                port = int(port_str) if port_str else 1883
                client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
                client.connect(host, port, keepalive=30)
                client.loop_start()
                self._mqtt_client = client
                print(f"[ESP32Bridge] MQTT connected to {host}:{port} topic={self.config.mqtt_topic}")
            except ImportError:
                self._warn_throttled("paho-mqtt is not installed; run `pip install paho-mqtt` for MQTT mode.")
            except Exception as exc:
                self._warn_throttled(f"MQTT connect failed ({self.config.mqtt_broker}): {exc}")

        if self.config.http_url:
            print(f"[ESP32Bridge] HTTP alert target configured: {self.config.http_url}")

    def send_record(self, record: dict[str, Any]) -> None:
        """Queue the latest detection record without blocking the caller."""
        if not self.enabled:
            return
        payload = build_esp32_payload(record)
        try:
            self._queue.get_nowait()
        except queue.Empty:
            pass
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            pass

    def _send_http(self, raw_json: str) -> None:
        if not self.config.http_url:
            return
        req = urllib.request.Request(
            self.config.http_url,
            data=raw_json.encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_s) as resp:
                resp.read(64)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self._warn_throttled(f"HTTP send failed ({self.config.http_url}): {exc}")

    def _send_serial(self, raw_json: str) -> None:
        if not self._serial_conn:
            return
        try:
            self._serial_conn.write((raw_json + "\n").encode("utf-8"))
            self._serial_conn.flush()
        except Exception as exc:
            self._warn_throttled(f"Serial write failed: {exc}")

    def _send_mqtt(self, raw_json: str) -> None:
        if not self._mqtt_client:
            return
        try:
            self._mqtt_client.publish(self.config.mqtt_topic, raw_json, qos=0)
        except Exception as exc:
            self._warn_throttled(f"MQTT publish failed: {exc}")

    def _worker(self) -> None:
        while not self._stop_event.is_set():
            try:
                payload = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            raw_json = json.dumps(payload, separators=(",", ":"))
            self._send_http(raw_json)
            self._send_serial(raw_json)
            self._send_mqtt(raw_json)

    def close(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        if self._serial_conn:
            try:
                self._serial_conn.close()
            except Exception:
                pass
        if self._mqtt_client:
            try:
                self._mqtt_client.loop_stop()
                self._mqtt_client.disconnect()
            except Exception:
                pass


def run_demo(bridge: ESP32Bridge, hold_sec: float = 3.0) -> None:
    """Cycle through all 5 ESP32 states so wiring/OLED/LEDs/buzzer can be verified."""
    demo_steps = [
        {
            "hardware_state": "NORMAL",
            "pred_label": "Benign",
            "confidence": 0.992,
            "throughput_mbps": 42.5,
            "rtt_ms": 11.4,
            "packet_loss_pct": 0.0,
            "connected_ues": 3,
            "top_src_ip": "10.45.0.2",
            "blocked_ips": [],
            "mitigation_active": False,
        },
        {
            "hardware_state": "DOS",
            "pred_label": "DoS",
            "confidence": 0.941,
            "throughput_mbps": 14.8,
            "rtt_ms": 68.2,
            "packet_loss_pct": 9.5,
            "connected_ues": 3,
            "top_src_ip": "10.45.0.21",
            "blocked_ips": [],
            "mitigation_active": False,
        },
        {
            "hardware_state": "DDOS",
            "pred_label": "DDoS",
            "confidence": 0.976,
            "throughput_mbps": 3.1,
            "rtt_ms": 185.0,
            "packet_loss_pct": 34.0,
            "connected_ues": 6,
            "top_src_ip": "10.45.0.22",
            "blocked_ips": [],
            "mitigation_active": False,
        },
        {
            "hardware_state": "MITIGATED",
            "pred_label": "DDoS",
            "confidence": 0.962,
            "throughput_mbps": 28.4,
            "rtt_ms": 22.7,
            "packet_loss_pct": 2.0,
            "connected_ues": 3,
            "top_src_ip": "10.45.0.22",
            "blocked_ips": ["10.45.0.22"],
            "mitigation_active": True,
        },
        {
            "hardware_state": "RECOVERED",
            "pred_label": "Benign",
            "confidence": 0.988,
            "throughput_mbps": 40.9,
            "rtt_ms": 12.6,
            "packet_loss_pct": 0.0,
            "connected_ues": 3,
            "top_src_ip": "10.45.0.2",
            "blocked_ips": ["10.45.0.22"],
            "mitigation_active": False,
        },
    ]
    for step in demo_steps:
        print(f"[ESP32 Demo] Sending state={step['hardware_state']} -> {build_esp32_payload(step)}")
        bridge.send_record(step)
        time.sleep(hold_sec)


def main() -> None:
    parser = argparse.ArgumentParser(description="Test or verify ESP32 hardware alert bridge.")
    parser.add_argument("--esp32-url", default=None, help="ESP32 HTTP endpoint, e.g. http://192.168.1.50/alert")
    parser.add_argument("--esp32-serial", default=None, help="ESP32 serial port, e.g. /dev/ttyUSB0 or COM3")
    parser.add_argument("--esp32-baud", type=int, default=115200)
    parser.add_argument("--esp32-mqtt", default=None, help="MQTT broker host[:port]")
    parser.add_argument("--esp32-topic", default="5gids/alerts")
    parser.add_argument("--demo", action="store_true", help="Cycle through NORMAL/DOS/DDOS/MITIGATED/RECOVERED")
    parser.add_argument("--hold-sec", type=float, default=3.0)
    args = parser.parse_args()

    bridge = ESP32Bridge(
        ESP32BridgeConfig(
            http_url=args.esp32_url,
            serial_port=args.esp32_serial,
            baudrate=args.esp32_baud,
            mqtt_broker=args.esp32_mqtt,
            mqtt_topic=args.esp32_topic,
        )
    )
    if not bridge.enabled:
        parser.error("Provide at least one of --esp32-url, --esp32-serial, or --esp32-mqtt.")
    try:
        if args.demo:
            run_demo(bridge, hold_sec=args.hold_sec)
    finally:
        bridge.close()


if __name__ == "__main__":
    main()
