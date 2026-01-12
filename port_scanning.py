#!/usr/bin/env python3
import os
import socket
import argparse
import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from scapy.all import (
    IP, TCP, Ether, srp1, sendp,
    conf, getmacbyip
)

# ---------------- CONFIG ----------------
TIMEOUT = 1
conf.verb = 0
conf.logLevel = "ERROR"
conf.route.resync()

# ---------------- DNS ----------------
def resolve_hostname(host):
    ips = set()
    try:
        for res in socket.getaddrinfo(host, None, socket.AF_INET):
            ips.add(res[4][0])
    except socket.gaierror:
        pass
    return list(ips)

# ---------------- TARGET PARSING ----------------
def parse_targets(target):
    """
    Retorna:
    - targets: lista de IPs
    - ip_to_host: dict {ip: hostname | None}
    """
    targets = set()
    ip_to_host = {}

    for item in target.split(","):
        item = item.strip()

        # Rede
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
                for ip in net.hosts():
                    ip = str(ip)
                    targets.add(ip)
                    ip_to_host.setdefault(ip, None)
                continue
            except ValueError:
                pass

        # IP direto
        try:
            ipaddress.ip_address(item)
            targets.add(item)
            ip_to_host.setdefault(item, None)
            continue
        except ValueError:
            pass

        # Hostname / DNS
        resolved_ips = resolve_hostname(item)
        if not resolved_ips:
            print(f"[!] Não foi possível resolver: {item}")
            continue

        for ip in resolved_ips:
            targets.add(ip)
            ip_to_host[ip] = item

    return sorted(targets), ip_to_host

# ---------------- PORT PARSING ----------------
def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

# ---------------- TCP CONNECT SCAN ----------------
def tcp_connect_scan(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            if s.connect_ex((ip, port)) == 0:
                return ip, port
    except Exception:
        pass
    return None

# ---------------- SYN SCAN ----------------
def syn_scan(ip, port):
    try:
        route = conf.route.route(ip)
        gateway = route[2] if route else None
        if not gateway:
            return None

        gw_mac = getmacbyip(gateway)
        if not gw_mac:
            return None

        src_port = 40000 + (port % 2000)

        syn = (
            Ether(dst=gw_mac) /
            IP(dst=ip) /
            TCP(sport=src_port, dport=port, flags="S")
        )

        resp = srp1(syn, timeout=TIMEOUT, verbose=False)

        if resp and resp.haslayer(TCP):
            flags = resp[TCP].flags

            # SYN-ACK => OPEN
            if flags & 0x12:
                rst = (
                    Ether(dst=gw_mac) /
                    IP(dst=ip) /
                    TCP(
                        sport=src_port,
                        dport=port,
                        flags="R",
                        seq=resp[TCP].ack
                    )
                )
                sendp(rst, verbose=False)
                return ip, port

    except Exception:
        pass

    return None

# ---------------- MAIN ----------------
def main():
    parser = argparse.ArgumentParser(
        description="TCP Scanner (Connect + SYN + DNS + JSON opcional)"
    )
    parser.add_argument("-t", "--target", required=True,
                        help="IP, lista, rede ou hostname (ex: google.com)")
    parser.add_argument("-p", "--ports", required=True,
                        help="Porta, lista ou range (ex: 22,80 ou 1-1024)")
    parser.add_argument("-T", "--threads", type=int, default=100)
    parser.add_argument("-s", "--scan", choices=["T", "S"], default="T",
                        help="T = TCP connect | S = SYN scan")
    parser.add_argument("--json", action="store_true",
                        help="Exibe output em JSON estruturado")
    args = parser.parse_args()

    # Check único de root
    if args.scan == "S" and os.geteuid() != 0:
        print("[!] SYN scan requer privilégios de root (use sudo)")
        return

    targets, ip_to_host = parse_targets(args.target)
    if not targets:
        print("[!] Nenhum alvo válido encontrado")
        return

    ports = parse_ports(args.ports)
    scan_func = syn_scan if args.scan == "S" else tcp_connect_scan

    results = []

    if not args.json:
        print(f"[+] Scan: {'SYN' if args.scan == 'S' else 'TCP CONNECT'}")
        print(f"[+] Alvos resolvidos: {len(targets)} IPs")
        print(f"[+] Portas: {len(ports)}\n")

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [
            executor.submit(scan_func, ip, port)
            for ip in targets
            for port in ports
        ]

        for future in as_completed(futures):
            result = future.result()
            if result:
                ip, port = result
                host = ip_to_host.get(ip)

                entry = {
                    "hostname": host,
                    "ip": ip,
                    "port": port,
                    "state": "open",
                    "scan_type": "syn" if args.scan == "S" else "connect"
                }
                results.append(entry)

                if not args.json:
                    if host:
                        print(f"[OPEN] {host} ({ip}):{port}")
                    else:
                        print(f"[OPEN] {ip}:{port}")

    # Output JSON final
    if args.json:
        print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
