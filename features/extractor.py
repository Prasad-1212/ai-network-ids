# features/extractor.py
from scapy.all import IP, TCP, UDP, ICMP, ARP, Raw
import math
import datetime
import collections

flow_packet_count = collections.defaultdict(int)
flow_start_time   = collections.defaultdict(lambda: datetime.datetime.now())

def calculate_entropy(data):
    if not data or len(data) == 0:
        return 0.0
    byte_counts = collections.Counter(data)
    total       = len(data)
    entropy     = 0.0
    for count in byte_counts.values():
        p        = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)

def get_protocol_number(packet):
    if   TCP  in packet: return 1
    elif UDP  in packet: return 2
    elif ICMP in packet: return 3
    elif ARP  in packet: return 4
    else:                return 0

def categorise_ttl(ttl):
    if   ttl <= 20:  return 0
    elif ttl <= 64:  return 1
    elif ttl <= 128: return 2
    else:            return 3

def is_suspicious_port(port):
    bad = {0,23,135,137,139,445,1433,3389,4444,5900,6666,6667,31337}
    return 1 if port in bad else 0

def is_well_known_port(port):
    return 1 if port < 1024 else 0

def extract_features(packet):
    if IP not in packet:
        return None

    src_ip      = packet[IP].src
    dst_ip      = packet[IP].dst
    ttl         = packet[IP].ttl
    packet_size = len(packet)
    protocol    = get_protocol_number(packet)
    ip_version  = packet[IP].version
    header_len  = packet[IP].ihl * 4

    src_port = dst_port = tcp_flags = 0
    window_size = syn_flag = ack_flag = fin_flag = 0

    if TCP in packet:
        src_port    = packet[TCP].sport
        dst_port    = packet[TCP].dport
        window_size = packet[TCP].window
        tcp_flags   = int(packet[TCP].flags)
        syn_flag    = 1 if packet[TCP].flags.S else 0
        ack_flag    = 1 if packet[TCP].flags.A else 0
        fin_flag    = 1 if packet[TCP].flags.F else 0
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    payload_data    = bytes(packet[Raw]) if Raw in packet else b""
    payload_size    = len(payload_data)
    payload_entropy = calculate_entropy(payload_data)

    flow_packet_count[src_ip] += 1
    elapsed  = (datetime.datetime.now() - flow_start_time[src_ip]).total_seconds()
    pkt_rate = round(flow_packet_count[src_ip] / elapsed, 2) if elapsed > 0 else 0.0

    return {
        "src_ip"          : src_ip,
        "dst_ip"          : dst_ip,
        "ttl"             : ttl,
        "packet_size"     : packet_size,
        "protocol"        : protocol,
        "ip_version"      : ip_version,
        "src_port"        : src_port,
        "dst_port"        : dst_port,
        "tcp_flags"       : tcp_flags,
        "window_size"     : window_size,
        "syn_flag"        : syn_flag,
        "ack_flag"        : ack_flag,
        "fin_flag"        : fin_flag,
        "payload_size"    : payload_size,
        "payload_entropy" : payload_entropy,
        "is_well_known"   : is_well_known_port(dst_port),
        "is_suspicious"   : is_suspicious_port(dst_port),
        "port_diff"       : abs(src_port - dst_port),
        "ttl_category"    : categorise_ttl(ttl),
        "pkt_rate"        : pkt_rate,
        "is_broadcast"    : 1 if dst_ip.endswith(".255") else 0,
        "header_length"   : header_len,
        "hour_of_day"     : datetime.datetime.now().hour,
    }

# ── runs only when you do: python features/extractor.py ──
if __name__ == "__main__":
    from scapy.all import sniff   # only sniff — nothing from features

    def print_features(pkt):
        f = extract_features(pkt)
        if f is None: return
        print(f"\n{'─'*50}")
        print(f"  {f['src_ip']}:{f['src_port']} → {f['dst_ip']}:{f['dst_port']}")
        print(f"{'─'*50}")
        for k, v in f.items():
            if k not in ("src_ip", "dst_ip"):
                print(f"  {k:<20} = {v}")

    print("Capturing 5 packets — open a browser tab now!\n")
    sniff(prn=print_features, count=5, store=False)
    print("\nDone! Extractor working correctly.")