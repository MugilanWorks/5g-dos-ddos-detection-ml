/*
 * EC23801 — Real-Time 5G DoS/DDoS Hardware Alert Terminal (ESP32 DevKit V1)
 *
 * Receives 1-second JSON status updates from src/esp32_bridge.py over:
 *   1) USB Serial (115200 baud, newline-delimited JSON) — always active
 *   2) Wi-Fi HTTP POST /alert (port 80, JSON body) — active if Wi-Fi connects
 *
 * Required Arduino Libraries (Library Manager):
 *   - Adafruit SSD1306
 *   - Adafruit GFX Library
 *   - ArduinoJson (v6 or v7)
 */

#include <WiFi.h>
#include <WebServer.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <ArduinoJson.h>

// -------- Wi-Fi Credentials (optional; USB Serial always works even offline) --------
const char* WIFI_SSID = "YOUR_WIFI_SSID";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// -------- Pin Definitions (ESP32 DevKit V1 30-Pin) --------
#define OLED_WIDTH   128
#define OLED_HEIGHT   64
#define OLED_ADDR   0x3C
#define I2C_SDA       21
#define I2C_SCL       22

#define LED_GREEN     25
#define LED_YELLOW    26
#define LED_RED       27
#define BUZZER_PIN    14
#define MUTE_BTN_PIN  33  // Optional pushbutton to GND (INPUT_PULLUP)

Adafruit_SSD1306 display(OLED_WIDTH, OLED_HEIGHT, &Wire, -1);
WebServer server(80);

struct TerminalState {
  String state = "NORMAL";       // NORMAL | DOS | DDOS | MITIGATED | RECOVERED
  String label = "Benign";
  float confidence = 1.0f;
  float throughputMbps = 0.0f;
  float rttMs = 0.0f;
  float lossPct = 0.0f;
  int ues = 0;
  String srcIp = "-";
  int blockedCount = 0;
  bool mitigated = false;
  unsigned long lastUpdateMs = 0;
};

TerminalState current;
bool wifiReady = false;
bool buzzerMuted = false;
String serialBuf;
unsigned long lastBeepMs = 0;
bool buzzerOn = false;
unsigned long buzzerStopMs = 0;
String lastStateForChirp = "NORMAL";

void setAllLeds(bool green, bool yellow, bool red) {
  digitalWrite(LED_GREEN, green ? HIGH : LOW);
  digitalWrite(LED_YELLOW, yellow ? HIGH : LOW);
  digitalWrite(LED_RED, red ? HIGH : LOW);
}

void triggerTone(int freqHz, unsigned long durationMs) {
  if (buzzerMuted) return;
  tone(BUZZER_PIN, freqHz);
  buzzerOn = true;
  buzzerStopMs = millis() + durationMs;
}

void stopToneNow() {
  noTone(BUZZER_PIN);
  buzzerOn = false;
}

void updateOutputs() {
  if (current.state == "NORMAL" || current.state == "RECOVERED") {
    setAllLeds(true, false, false);
    buzzerMuted = false;  // Reset mute once traffic returns to normal
    stopToneNow();
  } else if (current.state == "DOS") {
    setAllLeds(false, true, false);
  } else if (current.state == "DDOS") {
    setAllLeds(false, false, true);
  } else if (current.state == "MITIGATED") {
    setAllLeds(true, true, false);
    if (lastStateForChirp != "MITIGATED") {
      triggerTone(1400, 120);
    }
  }
  lastStateForChirp = current.state;
}

void serviceBuzzerPattern() {
  unsigned long now = millis();
  if (buzzerOn && now >= buzzerStopMs) {
    stopToneNow();
  }
  if (buzzerMuted) return;

  if (current.state == "DOS") {
    if (now - lastBeepMs >= 1500) {
      lastBeepMs = now;
      triggerTone(1800, 120);
    }
  } else if (current.state == "DDOS") {
    if (now - lastBeepMs >= 550) {
      lastBeepMs = now;
      triggerTone(2600, 180);
    }
  }
}

void renderOled() {
  display.clearDisplay();
  display.setTextColor(SSD1306_WHITE);

  // Header bar
  display.setTextSize(1);
  display.setCursor(0, 0);
  display.print("5G IDS TERMINAL");
  display.setCursor(96, 0);
  display.print(wifiReady ? "WIFI" : "USB");
  display.drawLine(0, 10, 127, 10, SSD1306_WHITE);

  // Primary State Banner
  display.setCursor(0, 14);
  display.setTextSize(2);
  if (current.state == "MITIGATED") {
    display.setTextSize(1);
    display.println("BLOCKED / MITIGATED");
  } else if (current.state == "DOS") {
    display.println("DoS ALERT!");
  } else if (current.state == "DDOS") {
    display.println("DDoS ALARM");
  } else if (current.state == "RECOVERED") {
    display.println("RECOVERED");
  } else {
    display.println("NORMAL 5G");
  }

  // Telemetry Details
  display.setTextSize(1);
  display.setCursor(0, 34);
  display.printf("Cls:%s %.0f%% UEs:%d", current.label.c_str(), current.confidence * 100.0f, current.ues);

  display.setCursor(0, 44);
  display.printf("Thr:%.1fM RTT:%.0fms", current.throughputMbps, current.rttMs);

  display.setCursor(0, 55);
  if (current.state == "MITIGATED" || current.blockedCount > 0) {
    display.printf("Blk:%d Src:%s", current.blockedCount, current.srcIp.c_str());
  } else if (wifiReady) {
    display.printf("IP:%s", WiFi.localIP().toString().c_str());
  } else {
    display.printf("Loss:%.1f%% Src:%s", current.lossPct, current.srcIp.c_str());
  }

  display.display();
}

bool applyJsonPayload(const String& raw) {
  StaticJsonDocument<512> doc;
  DeserializationError err = deserializeJson(doc, raw);
  if (err) {
    return false;
  }

  current.state = String((const char*)(doc["state"] | "NORMAL"));
  current.state.toUpperCase();
  current.label = String((const char*)(doc["label"] | "Benign"));
  current.confidence = doc["confidence"] | 1.0f;
  current.throughputMbps = doc["throughput_mbps"] | 0.0f;
  current.rttMs = doc["rtt_ms"] | 0.0f;
  current.lossPct = doc["loss_pct"] | 0.0f;
  current.ues = doc["ues"] | 0;
  current.srcIp = String((const char*)(doc["src_ip"] | "-"));
  current.blockedCount = doc["blocked_count"] | 0;
  current.mitigated = doc["mitigated"] | false;
  current.lastUpdateMs = millis();

  updateOutputs();
  renderOled();
  return true;
}

void handleHttpAlert() {
  if (!server.hasArg("plain")) {
    server.send(400, "application/json", "{\"error\":\"missing body\"}");
    return;
  }
  if (applyJsonPayload(server.arg("plain"))) {
    server.send(200, "application/json", "{\"status\":\"ok\"}");
  } else {
    server.send(400, "application/json", "{\"error\":\"invalid json\"}");
  }
}

void handleHttpRoot() {
  String html = "<html><body style='font-family:monospace'><h2>5G IDS ESP32 Terminal</h2>";
  html += "<p>State: <b>" + current.state + "</b> (" + current.label + ")</p>";
  html += "<p>Throughput: " + String(current.throughputMbps, 2) + " Mbps | RTT: " + String(current.rttMs, 1) + " ms</p>";
  html += "<p>Top Src IP: " + current.srcIp + " | Blocked IPs: " + String(current.blockedCount) + "</p>";
  html += "</body></html>";
  server.send(200, "text/html", html);
}

void setupWifiOptional() {
  if (String(WIFI_SSID) == "YOUR_WIFI_SSID") {
    Serial.println("[ESP32] Wi-Fi skipped (using USB Serial mode).");
    return;
  }
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) {
    delay(250);
  }
  if (WiFi.status() == WL_CONNECTED) {
    wifiReady = true;
    server.on("/", HTTP_GET, handleHttpRoot);
    server.on("/alert", HTTP_POST, handleHttpAlert);
    server.on("/health", HTTP_GET, []() { server.send(200, "text/plain", "ok"); });
    server.begin();
    Serial.print("[ESP32] HTTP Alert Endpoint: http://");
    Serial.print(WiFi.localIP());
    Serial.println("/alert");
  } else {
    Serial.println("[ESP32] Wi-Fi timeout; continuing in USB Serial mode.");
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_GREEN, OUTPUT);
  pinMode(LED_YELLOW, OUTPUT);
  pinMode(LED_RED, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(MUTE_BTN_PIN, INPUT_PULLUP);

  Wire.begin(I2C_SDA, I2C_SCL);
  if (!display.begin(SSD1306_SWITCHCAPVCC, OLED_ADDR)) {
    Serial.println("[ESP32] SSD1306 OLED not found at 0x3C (check SDA=21, SCL=22).");
  } else {
    display.clearDisplay();
    display.setTextSize(1);
    display.setTextColor(SSD1306_WHITE);
    display.setCursor(0, 16);
    display.println("5G AI-IDS Hardware");
    display.setCursor(0, 30);
    display.println("Booting...");
    display.display();
  }

  setupWifiOptional();
  updateOutputs();
  renderOled();
}

void loop() {
  if (wifiReady) {
    server.handleClient();
  }

  // Poll USB Serial for newline-delimited JSON payloads
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\n') {
      serialBuf.trim();
      if (serialBuf.length() > 0) {
        applyJsonPayload(serialBuf);
      }
      serialBuf = "";
    } else if (serialBuf.length() < 512) {
      serialBuf += c;
    }
  }

  // Optional physical mute button
  if (digitalRead(MUTE_BTN_PIN) == LOW) {
    buzzerMuted = true;
    stopToneNow();
  }

  serviceBuzzerPattern();
}
