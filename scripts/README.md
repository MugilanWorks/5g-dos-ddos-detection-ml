# `scripts/` — Module 2: Traffic Generation & Capture Automation

Store isolated Ubuntu bash/Python automation scripts here (confined strictly to virtual `uesimtun*` → `ogstun` interfaces):

- Benign traffic: `iPerf3` client/server throughput tests, HTTP requests, continuous ICMP RTT probes.
- Controlled DoS traffic: single-UE `Scapy` / `hping3` flood scripts (`SYN`, `UDP`, `ICMP`, `Slowloris`).
- Controlled DDoS traffic: multi-UE coordinated flooding across separate attacker tunnels.
- Raw packet capture: `tcpdump -i ogstun -w <session>.pcap`.

> Never execute flood scripts against external IP addresses or public networks. Keep all experiments strictly isolated inside your virtual 5G testbed.
