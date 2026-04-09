import sys, os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

print("🔍 Running System Health Check...\n")

# 1. Check Database
try:
    from database.db import get_connection
    conn = get_connection()
    if conn:
        print("✓ MySQL Connected")
        conn.close()
    else:
        print("✗ MySQL Connection Failed")
except Exception as e:
    print(f"✗ MySQL Error: {e}")

# 2. Check ML Model
try:
    from model.predict import predict
    
    test_input = {
        "syn_flag": 1,
        "pkt_rate": 9999,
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
    print(f"✓ Model Working → Prediction: {lbl} ({conf:.2%})")

except Exception as e:
    print(f"✗ Model Error: {e}")

# 3. Check Flask Dashboard
try:
    import urllib.request
    
    response = urllib.request.urlopen("http://localhost:5000", timeout=2)
    
    if response.status == 200:
        print("✓ Flask Dashboard Reachable")
    else:
        print("✗ Flask Responded but Not OK")

except Exception:
    print("✗ Flask Not Running → Start dashboard/app.py")

print("\n✅ All Systems Checked!")