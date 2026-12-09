# `data/` — Modules 2 & 3: Public Benchmarks & Custom 5G Dataset

Raw `.pcap`, `.pcapng`, and large `.csv` files are excluded by `.gitignore`. Place local datasets here on your Ubuntu/Windows machine:

1. **Public Benchmark (`5G-NIDD`):**
   - Download from [Fairdata Finland (`5G-NIDD`)](https://etsin.fairdata.fi/dataset/9d13ef28-2ca7-44b0-9950-225359afac65/data).
   - Contains Benign traffic + 8 attacks (`ICMPFlood`, `UDPFlood`, `SYNFlood`, `HTTPFlood`, `SlowrateDoS`, `SYNScan`, `TCPConnectScan`, `UDPScan`).
2. **Self-Generated Custom Dataset (`Open5GS + UERANSIM`):**
   - `1-second` sliding-window CSV rows combining **QoS metrics** (`throughput_mbps`, `avg_rtt_ms`, `jitter_ms`, `packet_loss_pct`, `tcp_retrans_rate`) with **flow/protocol features** (`pkt_rate`, `byte_rate`, `avg_pkt_size`, `flow_count`, `avg_flow_dur`, `syn_ratio`, `ack_ratio`, `rst_ratio`, `udp_ratio`, `icmp_ratio`, `unique_src_ips`, `src_ip_entropy`).
   - Dual labels: `label_binary` (`0=Normal`, `1=Attack`) and `label_multi` (`0=Normal`, `1=DoS`, `2=DDoS`).

> **Validation Rule:** Always split by **independent capture sessions/time intervals**—never randomly shuffle adjacent time windows across train and test sets.
