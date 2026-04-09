# capture/sniffer.py — The ears of our IDS system

# capture/sniffer.py — top of file
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
import datetime
import collections
import sys
import os

# This adds the ROOT folder to Python's search path
# so Python can find the "features" folder from anywhere
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from features.extractor import extract_features

# Counts packets per IP address — for DoS detection
packet_count = collections.defaultdict(int)

def handle_packet(packet):
    if IP in packet:
        features = extract_features(packet)

        src_ip   = packet[IP].src
        dst_ip   = packet[IP].dst
        ttl      = packet[IP].ttl
        pkt_size = len(packet)
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        packet_count[src_ip] += 1

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags    = str(packet[TCP].flags)
            window   = packet[TCP].window
            print(f"[{timestamp}] TCP  {src_ip}:{src_port} → {dst_ip}:{dst_port} | Flags={flags} | TTL={ttl} | Size={pkt_size} | Win={window}")
            check_for_attack(src_ip, dst_ip, src_port, dst_port, flags, pkt_size)

        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"[{timestamp}] UDP  {src_ip}:{src_port} → {dst_ip}:{dst_port} | TTL={ttl} | Size={pkt_size}")
            check_for_attack(src_ip, dst_ip, src_port, dst_port, "UDP", pkt_size)

        elif ICMP in packet:
            icmp_type = packet[ICMP].type
            print(f"[{timestamp}] ICMP {src_ip} → {dst_ip} | Type={icmp_type} | TTL={ttl} | Size={pkt_size}")

    elif ARP in packet:
        arp_op     = packet[ARP].op
        sender_ip  = packet[ARP].psrc
        sender_mac = packet[ARP].hwsrc
        target_ip  = packet[ARP].pdst
        if arp_op == 2:
            print(f"[ARP]  {sender_ip} ({sender_mac}) claims to own {target_ip} ← WATCH THIS!")


def check_for_attack(src_ip, dst_ip, src_port, dst_port, flags, pkt_size):
    suspicious_ports = {
        23:    "Telnet",
        3389:  "RDP",
        4444:  "Metasploit",
        1337:  "Backdoor",
        31337: "Elite backdoor",
    }
    if flags == "S" and packet_count[src_ip] > 100:
        print(f"\n  ⚠ ALERT: SYN FLOOD from {src_ip} ({packet_count[src_ip]} pkts)\n")

    if dst_port == 0:
        print(f"\n  ⚠ ALERT: Port 0 probe from {src_ip} — NULL scan\n")

    if dst_port in suspicious_ports:
        print(f"\n  ⚠ ALERT: Traffic to {dst_port} ({suspicious_ports[dst_port]}) from {src_ip}\n")

    if pkt_size < 40 and packet_count[src_ip] > 200:
        print(f"\n  ⚠ ALERT: Tiny packet flood from {src_ip}\n")


def start_sniffing(interface=None, packet_limit=0):
    print("=" * 55)
    print("   AI Network IDS — Sniffer Active")
    print("=" * 55)
    print("Press Ctrl+C to stop\n")
    try:
        sniff(prn=handle_packet, store=False, count=packet_limit, iface=interface)
    except KeyboardInterrupt:
        print(f"\nSniffer stopped. Unique IPs seen: {len(packet_count)}")


if __name__ == "__main__":
    start_sniffing(packet_limit=0)
