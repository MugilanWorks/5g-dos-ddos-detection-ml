# `scripts/` — Module 2: Traffic Generation & Capture Automation

All scripts are strictly confined to the isolated 5G lab subnet (`10.45.0.0/16` inside `ueransim-*` network namespaces → `ogstun`).

## Files
- [`setup_ubuntu_24_04.sh`](setup_ubuntu_24_04.sh) — Environment setup helper for Ubuntu 24.04.
- [`net_utils.py`](net_utils.py) — Shared `10.45.0.0/16` safety guardrails and UERANSIM namespace discovery.
- [`dn_server.py`](dn_server.py) — Non-blocking Data Network HTTP/Slowloris test server on `10.45.0.1:8080`.
- [`attack_gen.py`](attack_gen.py) — Controlled L3/L4/L7 flood generator (`syn_flood`, `udp_flood`, `icmp_flood`, `slowloris`) confined to `ueransim-*` namespaces.
- [`run_session.py`](run_session.py) — Runs one isolated labeled session (`benign`, `dos`, or `ddos`) and saves `ogstun.pcap`, `qos_ping.csv`, `iperf_normal.json`, and `session_meta.json` under `data/captures/<session_id>/`.
- [`collect_all_sessions.sh`](collect_all_sessions.sh) — Batch runner collecting 12 independent sessions (4 Benign including multi-UE flash crowd, 4 DoS, 4 DDoS) for leak-free train/val/test splits.

## Usage
1. Ensure `nr-gnb`, `ue_normal.yaml`, `ue_attacker_1.yaml`, and (for DDoS) `ue_attacker_2.yaml` are running.
2. Run a single verification session first:
   ```bash
   sudo ~/5g-ids-venv/bin/python /media/sf_SHARED/FINAL/scripts/run_session.py \
     --session-id test_benign --mode benign --attack none --duration 15
   ```
3. Or collect the full 12-session dataset (~7 minutes at 30 s/session):
   ```bash
   sudo bash /media/sf_SHARED/FINAL/scripts/collect_all_sessions.sh
   ```
