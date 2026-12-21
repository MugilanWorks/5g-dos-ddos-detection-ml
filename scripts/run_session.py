#!/usr/bin/env python3
"""Module 2 Session Orchestrator: capture ogstun PCAP + normal UE QoS logs per session.

Produces independent, cleanly labeled sessions under data/captures/<session_id>/:
  - ogstun.pcap       (raw UPF N6 packet capture via tcpdump)
  - qos_ping.csv      (continuous 5 Hz ICMP RTT/loss log from normal UE)
  - iperf_normal.json (normal UE iPerf3 TCP/UDP throughput & retransmission log)
  - session_meta.json (ground-truth session labels, UE IPs, timestamps & QoS summary)
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

from dn_server import NonBlockingHTTPServer
from net_utils import (
    DEFAULT_DN_IP,
    discover_ue_namespaces,
    get_ns_tun_ip,
    is_tcp_port_open,
    validate_lab_target,
)

LABEL_MAP = {
    "benign": (0, 0, "Benign"),
    "dos": (1, 1, "DoS"),
    "ddos": (1, 2, "DDoS"),
}
RTT_RE = re.compile(r"icmp_seq=(\d+).*time=([\d.]+)\s*ms")
NO_ANS_RE = re.compile(r"no answer yet for icmp_seq=(\d+)")


def _stop_proc(proc: Optional[subprocess.Popen], sig: int = signal.SIGTERM) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(sig)
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass


def _run_ping_probe(
    normal_ns: str,
    target_ip: str,
    out_csv: Path,
    stop_event: threading.Event,
    summary: Dict[str, float],
) -> None:
    cmd = ["ip", "netns", "exec", normal_ns, "ping", "-O", "-n", "-i", "0.2", "-W", "1", target_ip]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    rtts: List[float] = []
    ok_count = 0
    miss_count = 0

    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["epoch_ts", "icmp_seq", "rtt_ms", "ok"])
        assert proc.stdout is not None
        for line in proc.stdout:
            now = time.time()
            m_ok = RTT_RE.search(line)
            if m_ok:
                seq = int(m_ok.group(1))
                rtt = float(m_ok.group(2))
                writer.writerow([f"{now:.4f}", seq, f"{rtt:.3f}", 1])
                fh.flush()
                rtts.append(rtt)
                ok_count += 1
            else:
                m_miss = NO_ANS_RE.search(line)
                if m_miss:
                    seq = int(m_miss.group(1))
                    writer.writerow([f"{now:.4f}", seq, "", 0])
                    fh.flush()
                    miss_count += 1
            if stop_event.is_set():
                break

    _stop_proc(proc, signal.SIGINT)
    total = ok_count + miss_count
    summary["ping_ok"] = ok_count
    summary["ping_missed"] = miss_count
    summary["ping_loss_pct"] = (100.0 * miss_count / total) if total else 0.0
    summary["ping_avg_rtt_ms"] = (sum(rtts) / len(rtts)) if rtts else 0.0


def _run_http_pulses(normal_ns: str, target_ip: str, port: int, stop_event: threading.Event) -> None:
    """Periodic lightweight HTTP GETs from normal UE to mix realistic L7 traffic."""
    py_code = (
        f"import urllib.request; "
        f"urllib.request.urlopen('http://{target_ip}:{port}/health', timeout=2).read()"
    )
    while not stop_event.is_set():
        subprocess.run(
            ["ip", "netns", "exec", normal_ns, sys.executable, "-c", py_code],
            capture_output=True,
            check=False,
        )
        stop_event.wait(2.0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one isolated Module 2 capture session")
    parser.add_argument("--session-id", required=True, help="Unique session ID (e.g. benign_s1, dos_syn_s1)")
    parser.add_argument("--mode", required=True, choices=["benign", "dos", "ddos"])
    parser.add_argument(
        "--attack",
        default="none",
        choices=["none", "syn_flood", "udp_flood", "icmp_flood", "slowloris"],
        help="Attack type (use 'none' for benign)",
    )
    parser.add_argument("--duration", type=int, default=35, help="Session duration in seconds")
    parser.add_argument("--target", default=DEFAULT_DN_IP, help="Target DN IP on ogstun")
    parser.add_argument("--http-port", type=int, default=8080, help="DN HTTP server port")
    parser.add_argument("--normal-bitrate", default="0", help="Normal UE iPerf3 bitrate ('0' = full TCP, e.g. '10M' = UDP/paced TCP)")
    parser.add_argument("--normal-udp", action="store_true", help="Use UDP instead of TCP for normal iPerf3 load")
    parser.add_argument("--benign-multi-ue", action="store_true", help="Also run benign iPerf3 on a 2nd UE (flash crowd)")
    parser.add_argument("--rate-pps", type=int, default=450, help="Attack packet rate per attacker UE")
    parser.add_argument("--conns", type=int, default=60, help="Slowloris connections per attacker UE")
    parser.add_argument("--random-dport", action="store_true", help="Vary destination port during attack")
    parser.add_argument("--output-root", default=str(REPO_ROOT / "data" / "captures"), help="Root captures directory")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Error: run with sudo so tcpdump and ip netns exec have required privileges.")
    if args.mode == "benign" and args.attack != "none":
        sys.exit("Error: --mode benign requires --attack none.")
    if args.mode in ("dos", "ddos") and args.attack == "none":
        sys.exit(f"Error: --mode {args.mode} requires --attack (syn_flood|udp_flood|icmp_flood|slowloris).")

    target_ip = validate_lab_target(args.target)
    namespaces = discover_ue_namespaces()
    if not namespaces["normal"]:
        sys.exit("Error: normal UE namespace (*999700000000001*) not found. Start nr-ue with configs/ue_normal.yaml.")
    normal_ns = namespaces["normal"][0]
    normal_ip = get_ns_tun_ip(normal_ns)

    attacker_ns: List[str] = []
    if args.mode == "dos":
        if not namespaces["attackers"]:
            sys.exit("Error: no attacker UE namespace found. Start nr-ue with configs/ue_attacker_1.yaml.")
        attacker_ns = [namespaces["attackers"][0]]
    elif args.mode == "ddos":
        if len(namespaces["attackers"]) < 2:
            sys.exit(
                "Error: --mode ddos requires at least 2 active attacker UE namespaces "
                "(start both configs/ue_attacker_1.yaml and configs/ue_attacker_2.yaml)."
            )
        attacker_ns = namespaces["attackers"]
    elif args.benign_multi_ue and namespaces["attackers"]:
        attacker_ns = [namespaces["attackers"][0]]

    attacker_ips = [get_ns_tun_ip(ns) for ns in attacker_ns]

    session_dir = Path(args.output_root) / args.session_id
    session_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = session_dir / "ogstun.pcap"
    ping_csv_path = session_dir / "qos_ping.csv"
    iperf_json_path = session_dir / "iperf_normal.json"
    meta_path = session_dir / "session_meta.json"

    # Ensure DN HTTP server and iPerf3 server are listening on 10.45.0.1
    http_server: Optional[NonBlockingHTTPServer] = None
    http_thread: Optional[threading.Thread] = None
    if not is_tcp_port_open(target_ip, args.http_port):
        http_server = NonBlockingHTTPServer(target_ip, args.http_port)
        http_server.start()
        http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
        http_thread.start()

    iperf_server_proc: Optional[subprocess.Popen] = None
    if not is_tcp_port_open(target_ip, 5201):
        iperf_server_proc = subprocess.Popen(
            ["iperf3", "-s", "-B", target_ip, "-p", "5201"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)

    iperf_server2_proc: Optional[subprocess.Popen] = None
    if args.mode == "benign" and args.benign_multi_ue and not is_tcp_port_open(target_ip, 5202):
        iperf_server2_proc = subprocess.Popen(
            ["iperf3", "-s", "-B", target_ip, "-p", "5202"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.3)

    tcpdump_proc: Optional[subprocess.Popen] = None
    normal_iperf_proc: Optional[subprocess.Popen] = None
    extra_benign_proc: Optional[subprocess.Popen] = None
    attack_procs: List[subprocess.Popen] = []
    stop_event = threading.Event()
    ping_summary: Dict[str, float] = {}

    def _cleanup(*_args: object) -> None:
        stop_event.set()
        for p in attack_procs:
            _stop_proc(p)
        _stop_proc(extra_benign_proc)
        _stop_proc(normal_iperf_proc)
        _stop_proc(tcpdump_proc, signal.SIGINT)
        _stop_proc(iperf_server2_proc)
        _stop_proc(iperf_server_proc)
        if http_server is not None:
            http_server.stop()

    signal.signal(signal.SIGINT, _cleanup)
    signal.signal(signal.SIGTERM, _cleanup)

    start_epoch = time.time()
    try:
        print(
            f"[run_session] Starting '{args.session_id}' mode={args.mode} attack={args.attack} "
            f"duration={args.duration}s normal={normal_ip} attackers={attacker_ips}",
            flush=True,
        )
        tcpdump_proc = subprocess.Popen(
            ["tcpdump", "-i", "ogstun", "-s", "256", "-U", "-w", str(pcap_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)

        ping_thread = threading.Thread(
            target=_run_ping_probe,
            args=(normal_ns, target_ip, ping_csv_path, stop_event, ping_summary),
            daemon=True,
        )
        http_pulse_thread = threading.Thread(
            target=_run_http_pulses,
            args=(normal_ns, target_ip, args.http_port, stop_event),
            daemon=True,
        )
        ping_thread.start()
        http_pulse_thread.start()

        # Start normal UE background iPerf3 stream
        iperf_cmd = [
            "ip", "netns", "exec", normal_ns,
            "iperf3", "-c", target_ip, "-p", "5201",
            "-t", str(args.duration), "--connect-timeout", "3000", "-J",
        ]
        if args.normal_udp:
            iperf_cmd += ["-u", "-b", args.normal_bitrate if args.normal_bitrate != "0" else "5M", "-l", "1200", "--pacing-timer", "10000"]
        elif args.normal_bitrate != "0":
            iperf_cmd += ["-b", args.normal_bitrate]
        normal_iperf_proc = subprocess.Popen(iperf_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        if args.mode == "benign" and args.benign_multi_ue and attacker_ns:
            extra_cmd = [
                "ip", "netns", "exec", attacker_ns[0],
                "iperf3", "-c", target_ip, "-p", "5202",
                "-t", str(args.duration), "--connect-timeout", "3000", "-b", "15M",
            ]
            extra_benign_proc = subprocess.Popen(extra_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        if args.mode in ("dos", "ddos"):
            for ns in attacker_ns:
                atk_cmd = [
                    "ip", "netns", "exec", ns, sys.executable, str(SCRIPT_DIR / "attack_gen.py"),
                    "--attack", args.attack,
                    "--target", target_ip,
                    "--port", str(args.http_port),
                    "--rate-pps", str(args.rate_pps),
                    "--conns", str(args.conns),
                    "--duration", str(args.duration),
                ]
                if args.random_dport:
                    atk_cmd.append("--random-dport")
                attack_procs.append(subprocess.Popen(atk_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))

        # Wait for full session duration even if normal iPerf3 exits early under heavy attack
        if normal_iperf_proc is not None:
            stdout_data, _ = normal_iperf_proc.communicate(timeout=args.duration + 15)
            iperf_json_path.write_text(stdout_data or "{}", encoding="utf-8")

        remaining_s = (start_epoch + args.duration) - time.time()
        if remaining_s > 0:
            time.sleep(remaining_s)

        for p in attack_procs:
            if p.poll() is None:
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    _stop_proc(p)

        stop_event.set()
        ping_thread.join(timeout=3)
        http_pulse_thread.join(timeout=3)
    finally:
        end_epoch = time.time()
        _cleanup()

    label_binary, label_multi, label_name = LABEL_MAP[args.mode]
    iperf_mbps = 0.0
    try:
        iperf_obj = json.loads(iperf_json_path.read_text(encoding="utf-8"))
        end_sum = iperf_obj.get("end", {})
        recv = end_sum.get("sum_received") or end_sum.get("sum") or {}
        iperf_mbps = round(float(recv.get("bits_per_second", 0.0)) / 1e6, 3)
    except Exception:
        pass

    meta = {
        "session_id": args.session_id,
        "label_name": label_name,
        "label_binary": label_binary,
        "label_multi": label_multi,
        "attack_type": args.attack if args.mode != "benign" else ("benign_flash" if args.benign_multi_ue else "benign_normal"),
        "start_epoch": start_epoch,
        "end_epoch": end_epoch,
        "duration_s": round(end_epoch - start_epoch, 2),
        "target_ip": target_ip,
        "normal_namespace": normal_ns,
        "normal_ip": normal_ip,
        "attacker_namespaces": attacker_ns if args.mode != "benign" else [],
        "attacker_ips": attacker_ips if args.mode != "benign" else [],
        "pcap_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
        "normal_iperf_mbps": iperf_mbps,
        "qos_ping_summary": ping_summary,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[run_session] Done -> {session_dir}", flush=True)
    print(
        f"[run_session] pcap={meta['pcap_bytes'] / 1024:.1f} KB | "
        f"normal_iperf={iperf_mbps} Mbps | "
        f"avg_rtt={ping_summary.get('ping_avg_rtt_ms', 0.0):.2f} ms | "
        f"ping_loss={ping_summary.get('ping_loss_pct', 0.0):.2f}%",
        flush=True,
    )


if __name__ == "__main__":
    main()
