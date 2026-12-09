# `dashboard/` — Module 6: Real-Time Streamlit Security Dashboard

Place your live visualization app (`app.py`) here:

- Displays connected simulated UEs, incoming packet rate, predicted class (`Benign`, `DoS`, `DDoS`), model confidence, and per-window inference latency (`ms`).
- Plots live **Throughput (`Mbps`)**, **RTT Latency (`ms`)**, **Jitter (`ms`)**, and **Packet Loss (`%`)** curves to demonstrate **Before Attack → During Attack → After Mitigation** QoS recovery.
- Logs automated `iptables` / `tc` mitigation events and active blocked UE IPs.
