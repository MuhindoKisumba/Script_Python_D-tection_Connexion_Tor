#!/usr/bin/env python3
"""
Tor Network Connection Detection
Author: Muhind Kisumba
Purpose: Detect Tor usage / malware C2 traffic
"""

from scapy.all import *
import time
import logging

# ================= CONFIG =================
TOR_IP_FILE = "tor_ips.txt"
TOR_PORTS = {9001, 9030, 9050, 9051}
BEACON_THRESHOLD = 5
TIME_WINDOW = 30
LOG_FILE = "tor_detection.log"
# ==========================================

# Charger IP Tor
with open(TOR_IP_FILE) as f:
    TOR_IPS = set(line.strip() for line in f if line.strip())

connections = {}

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.WARNING,
    format="%(asctime)s - %(message)s"
)

def alert(msg):
    print(f"[🚨 TOR ALERT] {msg}")
    logging.warning(msg)

def detect_tor(pkt):
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    now = time.time()

    # 1 IP Tor connue
    if dst in TOR_IPS:
        alert(f"Connection to TOR node detected: {src} ➜ {dst}")

    # 2 Port Tor
    if pkt.haslayer(TCP):
        dport = pkt[TCP].dport
        if dport in TOR_PORTS:
            alert(f"TOR port usage detected: {src} ➜ port {dport}")

    # 3 Beaconing Tor
    key = (src, dst)
    if key not in connections:
        connections[key] = []

    connections[key].append(now)
    connections[key] = [t for t in connections[key] if now - t < TIME_WINDOW]

    if len(connections[key]) >= BEACON_THRESHOLD:
        alert(f"Possible TOR beaconing: {src} ➜ {dst}")
        connections[key] = []

def start():
    print("🧅 Tor Connection Detection Started...")
    sniff(filter="ip", prn=detect_tor, store=0)

if __name__ == "__main__":
    start()

