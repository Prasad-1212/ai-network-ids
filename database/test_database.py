# database/test_db.py — run this to test the database
import sys, os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database.db import save_packet, save_features, save_alert
from database.db import get_recent_alerts, get_threat_stats

print("Testing database connection...\n")

# Fake features dictionary — like what extract_features() returns
fake_features = {
    "src_ip": "10.0.0.99", "dst_ip": "192.168.1.1",
    "protocol": 1, "packet_size": 60, "ttl": 64,
    "ip_version": 4, "header_length": 20, "ttl_category": 1,
    "src_port": 54321, "dst_port": 443, "tcp_flags": 2,
    "syn_flag": 1, "ack_flag": 0, "fin_flag": 0,
    "window_size": 64240, "payload_size": 0,
    "payload_entropy": 0.0, "is_well_known": 1,
    "is_suspicious": 0, "port_diff": 53878,
    "pkt_rate": 5.0, "is_broadcast": 0, "hour_of_day": 23,
}

# Test 1: save a packet
packet_id = save_packet(fake_features)
print(f"✓ Packet saved  → id = {packet_id}")

# Test 2: save its features
ok = save_features(packet_id, fake_features)
print(f"✓ Features saved → success = {ok}")

# Test 3: save an alert
alert_id = save_alert(packet_id, "DoS", 0.94,
                      "10.0.0.99", "192.168.1.1")
print(f"✓ Alert saved   → id = {alert_id}")

# Test 4: read back recent alerts
print("\nRecent alerts in database:")
alerts = get_recent_alerts(limit=5)
for a in alerts:
    print(f"  {a['threat_type']} | {a['confidence']:.0%} | {a['src_ip']}")

# Test 5: threat statistics
print("\nThreat statistics:")
stats = get_threat_stats()
for threat, count in stats.items():
    print(f"  {threat}: {count}")