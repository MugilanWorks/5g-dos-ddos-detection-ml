# `configs/` — Module 1: 5G Network Simulation Configurations

Place your Ubuntu testbed configuration files for **Open5GS** and **UERANSIM** here:

- `open5gs-gnb.yaml` — Simulated 5G gNodeB (`nr-gnb`) connecting to Open5GS `AMF` over `N2` and `UPF` over `N3`.
- `ue_normal.yaml` — Legitimate simulated UE profiles (`IMSI`, `K`, `OPc`, matching PLMN/SST).
- `ue_attacker_*.yaml` — Controlled attacker UE configurations for single-source **DoS** and multi-UE **DDoS** experiments.
