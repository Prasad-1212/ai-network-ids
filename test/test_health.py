import sys, os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# 1. Check database
from database.db import get_connection
conn = get_connection()
print("✓ MySQL" if conn else "✗ MySQL FAILED")
if conn:
    conn.close()

# 2. Check model
from model.predict import predict

test_input = {
    "syn_flag": 1,
    "pkt_rate": 9999,  # fixed duplicate key
    "payload_size": 0,
    "protocol": 1,
    "ack_flag": 0,
    "fin_flag": 0,
    "dst_port": 80,
    "src_port": 1234,
    "ttl": 64,
    "packet_size": 40,
    "window_size": 1024,
    "tcp_flags": 2,
    "payload_entropy": 0.0,
    "is_well_known": 1,
    "is_suspicious": 0,
    "port_diff": 78,
    "ttl_category": 1,
    "is_broadcast": 0,
    "header_length": 20,
    "hour_of_day": 3,
    "ip_version": 4
}

lbl, conf = predict(test_input)
print(f"✓ Model predicts: {lbl} ({conf:.0%})")

# 3. Check Flask reachable
import urllib.request

try:
    urllib.request.urlopen("http://localhost:5000")
    print("✓ Flask dashboard reachable")
except:
    print("✗ Flask not running — start dashboard/app.py first")

print("\nAll systems checked!")