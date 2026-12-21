#!/usr/bin/env bash
# Collect an independent multi-session Module 2 dataset across Benign, DoS, and DDoS.
# Prerequisite: nr-gnb + ue_normal + ue_attacker_1 + ue_attacker_2 must be connected.
# Run with: sudo bash /media/sf_SHARED/FINAL/scripts/collect_all_sessions.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="/home/mugilan/5g-ids-venv/bin/python"
DURATION="${DURATION:-30}"
COOLDOWN="${COOLDOWN:-5}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo bash $0"
  exit 1
fi

run_one() {
  echo "============================================================"
  "$PY" "$SCRIPT_DIR/run_session.py" --duration "$DURATION" "$@"
  echo "[cooldown] Waiting ${COOLDOWN}s before next independent session..."
  sleep "$COOLDOWN"
}

# --- Benign Sessions (Train / Val / Test + Flash-Crowd Multi-UE) ---
run_one --session-id benign_s1_normal   --mode benign --attack none --normal-bitrate 10M
run_one --session-id benign_s2_udp      --mode benign --attack none --normal-udp --normal-bitrate 5M
run_one --session-id benign_s3_flash    --mode benign --attack none --benign-multi-ue --normal-bitrate 25M
run_one --session-id benign_s4_heavy    --mode benign --attack none --normal-bitrate 0

# --- Single-UE DoS Sessions (SYN, UDP, ICMP, Slowloris) ---
run_one --session-id dos_s1_syn         --mode dos --attack syn_flood --rate-pps 500 --random-dport
run_one --session-id dos_s2_udp         --mode dos --attack udp_flood --rate-pps 500 --random-dport
run_one --session-id dos_s3_icmp        --mode dos --attack icmp_flood --rate-pps 500
run_one --session-id dos_s4_slowloris   --mode dos --attack slowloris --conns 60

# --- Multi-UE DDoS Sessions (requires ue_attacker_1 + ue_attacker_2) ---
run_one --session-id ddos_s1_syn        --mode ddos --attack syn_flood --rate-pps 400 --random-dport
run_one --session-id ddos_s2_udp        --mode ddos --attack udp_flood --rate-pps 400 --random-dport
run_one --session-id ddos_s3_icmp       --mode ddos --attack icmp_flood --rate-pps 400
run_one --session-id ddos_s4_slowloris  --mode ddos --attack slowloris --conns 50

echo "============================================================"
echo "Module 2 collection complete. Sessions saved in /media/sf_SHARED/FINAL/data/captures/"
