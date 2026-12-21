"""Shared networking and safety helpers for Module 2 traffic & capture scripts."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from typing import Dict, List, Optional

LAB_SUBNET = ipaddress.ip_network("10.45.0.0/16")
DEFAULT_DN_IP = "10.45.0.1"
NORMAL_IMSI_MARKER = "999700000000001"


def validate_lab_target(target_ip: str) -> str:
    """Ensure target IP is strictly inside the isolated 5G lab subnet (10.45.0.0/16)."""
    try:
        addr = ipaddress.ip_address(target_ip.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid target IP address: {target_ip!r}") from exc
    if addr not in LAB_SUBNET:
        raise PermissionError(
            f"Safety block: target {target_ip} is outside isolated 5G lab subnet {LAB_SUBNET}."
        )
    return str(addr)


def discover_ue_namespaces() -> Dict[str, List[str]]:
    """Return active UERANSIM network namespaces split into normal and attacker lists."""
    res = subprocess.run(
        ["ip", "netns", "list"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return {"normal": [], "attackers": [], "all": []}

    names: List[str] = []
    for line in res.stdout.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if token.startswith("ueransim-"):
            names.append(token)
    names.sort()

    normal = [n for n in names if NORMAL_IMSI_MARKER in n]
    attackers = [n for n in names if NORMAL_IMSI_MARKER not in n]
    return {"normal": normal, "attackers": attackers, "all": names}


def get_ns_tun_ip(namespace: Optional[str] = None, iface: str = "uesimtun0") -> str:
    """Return the IPv4 address assigned to uesimtun0 (in given namespace or current)."""
    cmd = ["ip", "-4", "-o", "addr", "show", iface]
    if namespace:
        cmd = ["ip", "netns", "exec", namespace] + cmd
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(
            f"Interface {iface} not found"
            + (f" in namespace {namespace}" if namespace else "")
            + f": {res.stderr.strip()}"
        )
    match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", res.stdout)
    if not match:
        raise RuntimeError(f"No IPv4 address on {iface}: {res.stdout.strip()}")
    return match.group(1)


def is_tcp_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    """Return True if a TCP service is listening on host:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0
